use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use transitus_core::button_bar::{HookArg, HookArgs, Piece, ScriptHookId};
use transitus_core::model::Button;
use transitus_core::storage::AtomicWriter;
use transitus_script::api::{ErrorKind, VaultAccess};
use transitus_vault::Vault;

use super::*;

const PASSWORD: &str = "s3cret-pass";
const USERNAME: &str = "svc-backup";

#[derive(Default)]
struct Recorder {
    writes: RefCell<Vec<(TabId, Vec<u8>)>>,
    /// What VNC tabs were typed.
    typed: RefCell<Vec<(TabId, Vec<Piece<'static>>)>>,
    /// Why VNC tabs refuse to be typed into, when they do.
    refusal: Option<Refusal>,
    /// The sessions the sink knows besides whatever the test pushes.
    sessions: Vec<ActiveSession>,
    /// The script that holds a tab, as the user's sink reports it.
    held: RefCell<std::collections::HashMap<TabId, String>>,
}

impl Recorder {
    fn with_sessions(sessions: Vec<ActiveSession>) -> Self {
        Self {
            sessions,
            ..Self::default()
        }
    }

    fn written(&self) -> Vec<u8> {
        self.writes
            .borrow()
            .iter()
            .flat_map(|(_, bytes)| bytes.clone())
            .collect()
    }

    fn written_to(&self, tab: TabId) -> Vec<u8> {
        self.writes
            .borrow()
            .iter()
            .filter(|(to, _)| *to == tab)
            .flat_map(|(_, bytes)| bytes.clone())
            .collect()
    }
}

impl SendSink for Recorder {
    fn kind(&self, tab: TabId) -> Option<TabKind> {
        self.session(tab)
            .and_then(|session| session.focus.text_kind())
    }

    fn send(&self, tab: TabId, bytes: &[u8]) -> bool {
        self.writes.borrow_mut().push((tab, bytes.to_vec()));
        true
    }

    fn type_pieces(&self, tab: TabId, pieces: &[Piece<'_>]) -> Result<usize, Refusal> {
        if let Some(refusal) = self.refusal {
            return Err(refusal);
        }
        let owned = pieces.iter().cloned().map(Piece::into_owned).collect();
        self.typed.borrow_mut().push((tab, owned));
        Ok(0)
    }

    fn session(&self, tab: TabId) -> Option<ActiveSession> {
        self.sessions.iter().find(|s| s.tab == tab).cloned()
    }

    fn held_by(&self, tab: TabId) -> Option<String> {
        self.held.borrow().get(&tab).cloned()
    }
}

struct OneCredential(CredentialRef);

impl SecretSource for OneCredential {
    fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        if credential == self.0 {
            Ok(Secret::new(PASSWORD.to_owned()))
        } else {
            Err(SecretError::NotFound)
        }
    }

    fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        if credential == self.0 {
            Ok(Secret::new(USERNAME.to_owned()))
        } else {
            Err(SecretError::NotFound)
        }
    }
}

/// One credential in a vault whose lock the test flips; reads fail with `Locked` meanwhile.
struct LockableVault {
    credential: CredentialRef,
    locked: Arc<AtomicBool>,
}

impl LockableVault {
    fn read(&self, credential: CredentialRef, value: &str) -> Result<Secret<String>, SecretError> {
        if self.locked.load(Ordering::SeqCst) {
            Err(SecretError::Locked)
        } else if credential == self.credential {
            Ok(Secret::new(value.to_owned()))
        } else {
            Err(SecretError::NotFound)
        }
    }
}

impl SecretSource for LockableVault {
    fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        self.read(credential, PASSWORD)
    }

    fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        self.read(credential, USERNAME)
    }
}

/// The same allowed scripts for every entry, readable only while the vault is unlocked; `broken`
/// makes the list unreadable.
struct FixedLists {
    allowed: Vec<ScriptIdentity>,
    locked: Arc<AtomicBool>,
    broken: bool,
}

impl FixedLists {
    fn of(allowed: &[&str], locked: &Arc<AtomicBool>) -> Box<Self> {
        Box::new(Self {
            allowed: allowed
                .iter()
                .map(|script| ScriptIdentity::parse(script).expect("identity"))
                .collect(),
            locked: Arc::clone(locked),
            broken: false,
        })
    }
}

impl EntryScriptLists for FixedLists {
    fn allowed(&self, _credential: CredentialRef) -> Result<Vec<ScriptIdentity>, VaultError> {
        if self.locked.load(Ordering::SeqCst) {
            Err(VaultError::Locked)
        } else if self.broken {
            Err(VaultError::KeyChanged)
        } else {
            Ok(self.allowed.clone())
        }
    }
}

/// Answers every request to unlock; `unlocks` says whether the answer also opens the vault.
struct FakeAsk {
    locked: Arc<AtomicBool>,
    answer: bool,
    unlocks: bool,
    asked: Arc<AtomicUsize>,
}

impl UnlockAsk for FakeAsk {
    fn ask(&self) -> BoxFuture<'static, bool> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let (locked, answer, unlocks) = (Arc::clone(&self.locked), self.answer, self.unlocks);
        Box::pin(async move {
            if unlocks {
                locked.store(false, Ordering::SeqCst);
            }
            answer
        })
    }
}

/// A locked vault with `credential`, and a panel that asks `answer` to unlock it.
struct LockedRig {
    panel: ButtonBarPanel,
    locked: Arc<AtomicBool>,
    asked: Arc<AtomicUsize>,
    credential: CredentialRef,
    _dir: tempfile::TempDir,
}

impl LockedRig {
    fn new(button: &str, answer: bool, unlocks: bool) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let credential = CredentialRef::random();
        let text = button.replace("ID", &credential.0.to_string());
        let mut panel = panel_with(&dir, vec![bar("Login", &[("Login", send(&text))])]);
        let locked = Arc::new(AtomicBool::new(true));
        let asked = Arc::new(AtomicUsize::new(0));
        panel.secrets = Box::new(LockableVault {
            credential,
            locked: Arc::clone(&locked),
        });
        panel.entry_scripts = FixedLists::of(&[], &locked);
        panel.unlock = Some(Arc::new(FakeAsk {
            locked: Arc::clone(&locked),
            answer,
            unlocks,
            asked: Arc::clone(&asked),
        }));
        panel.set_active(Some(active(None)));
        Self {
            panel,
            locked,
            asked,
            credential,
            _dir: dir,
        }
    }

    fn asks(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

/// The messages `task` yields without waiting for a timer.
fn outputs(task: Task<Message>) -> Vec<Message> {
    use std::task::{Context, Poll, Waker};

    use iced::futures::StreamExt;

    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    let mut context = Context::from_waker(Waker::noop());
    let mut messages = Vec::new();
    // A task yields to the runtime once before it starts, so a few polls get past that;
    // one that is still waiting after them (a timer) yields nothing here.
    let mut idle = 0;
    loop {
        let next = std::pin::pin!(stream.next());
        match std::future::Future::poll(next, &mut context) {
            Poll::Ready(Some(iced_runtime::Action::Output(message))) => messages.push(message),
            Poll::Ready(Some(_)) => {}
            Poll::Ready(None) => return messages,
            Poll::Pending if idle < 8 => idle += 1,
            Poll::Pending => return messages,
        }
    }
}

fn send(text: &str) -> ButtonAction {
    ButtonAction::SendString(EscapedString::parse(text).expect("parses"))
}

fn bar(name: &str, buttons: &[(&str, ButtonAction)]) -> ButtonBar {
    ButtonBar {
        id: ButtonBarId::random(),
        name: name.into(),
        buttons: buttons
            .iter()
            .map(|(label, action)| Button {
                label: (*label).into(),
                action: action.clone(),
                hook_args: Default::default(),
                hook_ask: false,
            })
            .collect(),
        schema_version: ButtonBar::SCHEMA_VERSION,
    }
}

fn active(session: Option<SessionId>) -> ActiveSession {
    ActiveSession {
        tab: TabId::test(1),
        focus: FocusKind::Terminal,
        session,
        connected: true,
        context: SessionContext {
            session: "sw1".into(),
            host: Some("10.0.0.1".into()),
            port: Some(22),
            user: Some("admin".into()),
            now: DateTime::from_unix(0),
        },
    }
}

fn panel_with(dir: &tempfile::TempDir, bars: Vec<ButtonBar>) -> ButtonBarPanel {
    let mut panel = ButtonBarPanel::default();
    panel.open(dir.path(), dir.path(), VaultSlot::default());
    for bar in bars {
        panel.save_bar(&bar).expect("save bar");
        panel.bars.push(bar);
    }
    panel.sort_bars();
    panel
}

#[test]
fn the_vault_source_reads_one_password_and_fails_closed_when_locked() {
    use transitus_vault::{MasterPasswordKek, VaultEntry};
    let dir = tempfile::tempdir().expect("tempdir");
    let kek = MasterPasswordKek::for_tests(Secret::new("correct horse".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("create vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(PASSWORD.to_owned())))
        .with_username(USERNAME)
        .expect("username");
    let key = VaultEntry::new(EntryKind::KeyFileRef("id_rsa".into()));
    let (entry_id, key_id) = (entry.id, key.id);
    vault.put_entry(&entry).expect("put");
    vault.put_entry(&key).expect("put");
    let vault = Arc::new(Mutex::new(vault));
    let secrets = VaultSecrets::new(VaultSlot::filled(vault.clone()));

    let password = secrets.password(entry_id).expect("password");
    assert_eq!(password.expose_secret(), PASSWORD);
    let username = secrets.username(entry_id).expect("username");
    assert_eq!(username.expose_secret(), USERNAME);
    assert_eq!(
        secrets.password(CredentialRef::random()).err(),
        Some(SecretError::NotFound)
    );
    assert_eq!(
        secrets.username(CredentialRef::random()).err(),
        Some(SecretError::NotFound)
    );
    assert_eq!(
        secrets.password(key_id).err(),
        Some(SecretError::NoPassword)
    );
    assert_eq!(
        secrets.username(key_id).err(),
        Some(SecretError::NoUsername)
    );

    vault.lock().expect("lock").lock();
    assert_eq!(secrets.password(entry_id).err(), Some(SecretError::Locked));
    assert_eq!(secrets.username(entry_id).err(), Some(SecretError::Locked));
    assert_eq!(
        secrets.exists(entry_id),
        Some(true),
        "the file names are listed while locked"
    );
    assert_eq!(secrets.exists(CredentialRef::random()), Some(false));
    assert_eq!(
        VaultSecrets::default().password(entry_id).err(),
        Some(SecretError::Unavailable)
    );
    assert_eq!(VaultSecrets::default().exists(entry_id), None);
}

#[test]
fn a_vault_user_reference_writes_the_username_and_keeps_it_out_of_the_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let credential = CredentialRef::random();
    let login = bar(
        "Login",
        &[("User", send(&format!("{{vault-user:{}}}\\r", credential.0)))],
    );
    let mut panel = panel_with(&dir, vec![login]);
    panel.secrets = Box::new(OneCredential(credential));
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(sink.written(), format!("{USERNAME}\r").into_bytes());
    assert_eq!(panel.notice, None);
}

#[test]
fn a_vault_created_after_the_panel_opened_resolves_a_vault_reference() {
    use transitus_vault::{MasterPasswordKek, VaultEntry};
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = tempfile::tempdir().expect("tempdir");
    let kek = MasterPasswordKek::for_tests(Secret::new("correct horse".to_owned())).expect("kek");
    let mut vault = Vault::create(vault_dir.path(), &kek).expect("create vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(PASSWORD.to_owned())));
    vault.put_entry(&entry).expect("put");
    let login = bar(
        "Login",
        &[("Password", send(&format!("{{vault:{}}}\\r", entry.id.0)))],
    );
    let slot = VaultSlot::default();
    let mut panel = ButtonBarPanel::default();
    panel.open(dir.path(), dir.path(), slot.clone());
    panel.save_bar(&login).expect("save bar");
    panel.bars.push(login);
    let asked = Arc::new(AtomicUsize::new(0));
    panel.unlock = Some(Arc::new(FakeAsk {
        locked: Arc::default(),
        answer: true,
        unlocks: false,
        asked: Arc::clone(&asked),
    }));
    panel.set_active(Some(active(None)));

    let sink = Recorder::default();
    let _ = panel.update(Message::Pressed(0), &sink);
    assert!(sink.written().is_empty(), "no vault, nothing written");
    assert!(panel.notice.is_some(), "the press says why");
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "no vault, no unlock dialog"
    );

    assert!(slot.fill(Arc::new(Mutex::new(vault))));
    panel.notice = None;
    let sink = Recorder::default();
    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(sink.written(), format!("{PASSWORD}\r").into_bytes());
    assert_eq!(panel.notice, None);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

#[test]
fn a_press_and_an_invoke_say_that_the_vault_could_not_be_opened() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id = CredentialRef::random();
    let login = bar(
        "Login",
        &[("Password", send(&format!("{{vault:{}}}\\r", id.0)))],
    );
    let bar_id = login.id;
    let slot = VaultSlot::default();
    slot.mark_unopened();
    let mut panel = ButtonBarPanel::default();
    panel.open(dir.path(), dir.path(), slot);
    panel.save_bar(&login).expect("save bar");
    panel.bars.push(login);
    let tab = active(None);
    panel.set_active(Some(tab.clone()));
    let sink = Recorder::with_sessions(vec![tab.clone()]);

    let _ = panel.update(Message::Pressed(0), &sink);
    let pressed = panel.notice.clone();
    let grant = VaultAccess::only([id]);
    let invoked = panel.invoke(tab.tab, bar_id, 0, None, &grant, &sink);

    assert_eq!(
        pressed.as_deref(),
        Some(strings::BUTTON_BARS_VAULT_UNOPENED)
    );
    assert_eq!(
        invoked.err(),
        Some(InvokeError::Failed(
            strings::BUTTON_BARS_VAULT_UNOPENED.to_owned()
        ))
    );
    assert!(sink.written().is_empty());
}

#[test]
fn a_locked_vault_asks_once_and_then_sends_the_same_string() {
    let mut rig = LockedRig::new("user{delay:10ms}{vault:ID}\\r", true, true);
    let sink = Recorder::default();
    let plan = SendPlan::new(
        &active(None),
        TabKind::Terminal,
        EscapedString::parse(&format!(
            "user{{delay:10ms}}{{vault:{}}}\\r",
            rig.credential.0
        ))
        .expect("parses"),
    );

    let _pause = rig.panel.run(plan.clone(), &sink);
    assert_eq!(
        sink.written(),
        b"user",
        "the text before the delay goes out"
    );
    let mut resume = plan;
    resume.next = 2;
    let asking = rig.panel.update(Message::Resume(resume), &sink);

    assert_eq!(rig.asks(), 1);
    assert_eq!(
        sink.written(),
        b"user",
        "nothing of the password before the answer"
    );
    assert_eq!(rig.panel.notice, None);
    let mut answers = outputs(asking);
    assert_eq!(answers.len(), 1);
    let Some(Message::VaultAnswered(plans, true)) = answers.pop() else {
        panic!("the answer is a VaultAnswered(.., true): {answers:?}");
    };
    assert_eq!(plans.len(), 1);
    assert_eq!(
        plans[0].next, 2,
        "resumes at the chunk that needed the vault"
    );
    assert!(!rig.locked.load(Ordering::SeqCst));

    let _ = rig.panel.update(Message::VaultAnswered(plans, true), &sink);

    assert_eq!(
        sink.written(),
        format!("user{PASSWORD}\r").into_bytes(),
        "the text before the failing chunk is not sent twice"
    );
    assert_eq!(rig.asks(), 1);
    assert_eq!(rig.panel.notice, None);
}

#[test]
fn a_click_on_a_locked_vault_sends_nothing_until_it_is_unlocked() {
    let mut rig = LockedRig::new("a{vault:ID}", true, true);
    let sink = Recorder::default();

    let asking = rig.panel.update(Message::Pressed(0), &sink);

    assert_eq!(rig.asks(), 1);
    assert!(sink.written().is_empty());
    for answer in outputs(asking) {
        let _ = rig.panel.update(answer, &sink);
    }
    assert_eq!(sink.written(), format!("a{PASSWORD}").into_bytes());
}

#[test]
fn a_vault_locked_again_after_the_unlock_fails_without_asking_a_second_time() {
    // The user answers yes, but the vault is locked again by the time the string resolves.
    let mut rig = LockedRig::new("{vault:ID}\\r", true, false);
    let sink = Recorder::default();

    let asking = rig.panel.update(Message::Pressed(0), &sink);
    for answer in outputs(asking) {
        let again = rig.panel.update(answer, &sink);
        assert!(outputs(again).is_empty(), "no second request");
    }

    assert_eq!(rig.asks(), 1);
    assert!(sink.written().is_empty());
    assert_eq!(
        rig.panel.notice.as_deref(),
        Some(strings::BUTTON_BARS_VAULT_LOCKED)
    );
}

#[test]
fn a_skipped_unlock_writes_nothing_and_says_the_vault_is_locked() {
    let mut rig = LockedRig::new("{vault:ID}\\r", false, false);
    let sink = Recorder::default();

    let asking = rig.panel.update(Message::Pressed(0), &sink);
    let answers = outputs(asking);
    assert!(matches!(
        &answers[..],
        [Message::VaultAnswered(plans, false)] if plans.len() == 1
    ));
    for answer in answers {
        let _ = rig.panel.update(answer, &sink);
    }

    assert!(sink.written().is_empty());
    assert_eq!(
        rig.panel.notice.as_deref(),
        Some(strings::BUTTON_BARS_VAULT_LOCKED)
    );
    assert_eq!(rig.asks(), 1);
}

#[test]
fn without_a_way_to_ask_a_locked_vault_keeps_the_plain_notice() {
    let mut rig = LockedRig::new("{vault:ID}\\r", true, true);
    rig.panel.unlock = None;
    let sink = Recorder::default();

    let task = rig.panel.update(Message::Pressed(0), &sink);

    assert!(outputs(task).is_empty());
    assert_eq!(rig.asks(), 0);
    assert!(sink.written().is_empty());
    assert_eq!(
        rig.panel.notice.as_deref(),
        Some("The vault is locked or not available")
    );
}

#[test]
fn a_group_send_to_several_locked_sessions_asks_exactly_once() {
    let mut rig = LockedRig::new("{vault:ID}\\r", true, true);
    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 10);
    let ids = [SessionId::random(), SessionId::random()];
    let members = [
        member(1, "sw1", ids[0], true),
        member(2, "sw2", ids[1], true),
    ];
    let login = rig.panel.bars.clone();
    let mut group = group_panel(&dir, login, &members, &ids);
    group.secrets = std::mem::replace(&mut rig.panel.secrets, Box::new(VaultSecrets::default()));
    group.unlock = rig.panel.unlock.take();
    let sink = Recorder::with_sessions(members.to_vec());

    let asking = group.update(Message::Pressed(0), &sink);

    assert_eq!(rig.asks(), 1, "one request for both sessions");
    assert!(sink.written().is_empty());
    let answers = outputs(asking);
    assert!(matches!(
        &answers[..],
        [Message::VaultAnswered(plans, true)] if plans.len() == 2
    ));
    for answer in answers {
        let _ = group.update(answer, &sink);
    }
    let expected = format!("{PASSWORD}\r").into_bytes();
    assert_eq!(sink.written_to(TabId::test(1)), expected);
    assert_eq!(sink.written_to(TabId::test(2)), expected);
    assert_eq!(rig.asks(), 1);
}

#[test]
fn invoke_never_opens_the_unlock_dialog() {
    let mut rig = LockedRig::new("{vault:ID}\\r", true, true);
    let bar = rig.panel.bars[0].id;
    let tab = active(None);
    let sink = Recorder::with_sessions(vec![tab.clone()]);

    let grant = VaultAccess::only([rig.credential]);
    let result = rig.panel.invoke(tab.tab, bar, 0, None, &grant, &sink);

    assert_eq!(
        result.err(),
        Some(InvokeError::Failed(
            strings::BUTTON_BARS_VAULT_LOCKED.to_owned()
        ))
    );
    assert_eq!(rig.asks(), 0);
    assert!(sink.written().is_empty());
}

/// An API caller whose grant lacks a credential the button types gets nothing typed and the
/// vault is not read, whichever token names it; the granted caller gets the password.
#[test]
fn invoke_types_a_vault_entry_only_for_a_caller_granted_it() {
    for text in ["echo {vault:ID}\\r", "{vault-user:ID}"] {
        let mut rig = LockedRig::new(text, true, true);
        rig.locked.store(false, Ordering::SeqCst);
        let bar = rig.panel.bars[0].id;
        let tab = active(None);
        let sink = Recorder::with_sessions(vec![tab.clone()]);

        for denied in [
            VaultAccess::none(),
            VaultAccess::only([CredentialRef::random()]),
        ] {
            let result = rig.panel.invoke(tab.tab, bar, 0, None, &denied, &sink);

            assert_eq!(result.err(), Some(InvokeError::VaultDenied), "{text}");
        }
        assert!(sink.written().is_empty(), "{text}");
        assert_eq!(rig.asks(), 0);
    }

    let mut rig = LockedRig::new("echo {vault:ID}\\r", true, true);
    rig.locked.store(false, Ordering::SeqCst);
    let bar = rig.panel.bars[0].id;
    let tab = active(None);
    let sink = Recorder::with_sessions(vec![tab.clone()]);
    let granted = VaultAccess::only([CredentialRef::random(), rig.credential]);

    let _ = rig
        .panel
        .invoke(tab.tab, bar, 0, None, &granted, &sink)
        .expect("granted");

    assert_eq!(sink.written(), format!("echo {PASSWORD}\r").into_bytes());
}

#[test]
fn invoke_types_a_button_without_vault_tokens_for_a_caller_without_a_grant() {
    assert_eq!(invoke_text("uptime\\r", None), Ok(b"uptime\r".to_vec()));
}

#[test]
fn the_unlock_message_prints_no_prompt_answers() {
    let mut plan = SendPlan::new(
        &active(None),
        TabKind::Terminal,
        EscapedString::parse("{prompt:Pw}").expect("parses"),
    );
    plan.answers.set("Pw", "hunter2");
    let printed = format!("{:?}", Message::VaultAnswered(vec![plan], true));
    assert!(!printed.contains("hunter2"), "{printed}");
}

#[test]
fn importing_a_bar_names_the_credentials_this_vault_lacks() {
    struct Holding(CredentialRef);
    impl SecretSource for Holding {
        fn password(&self, _: CredentialRef) -> Result<Secret<String>, SecretError> {
            Err(SecretError::Locked)
        }

        fn username(&self, _: CredentialRef) -> Result<Secret<String>, SecretError> {
            Err(SecretError::Locked)
        }

        fn exists(&self, credential: CredentialRef) -> Option<bool> {
            Some(credential == self.0)
        }
    }

    let (held, absent, also_absent) = (
        CredentialRef::random(),
        CredentialRef::random(),
        CredentialRef::random(),
    );
    let text = |bars: Vec<ButtonBar>| {
        let source_dir = tempfile::tempdir().expect("tempdir");
        let panel = panel_with(&source_dir, bars);
        BarExport::from_bars(panel.bars.iter())
            .to_toml()
            .expect("export")
    };
    let import = |text: String| {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, Vec::new());
        panel.secrets = Box::new(Holding(held));
        let _ = panel.update(Message::ClipboardRead(Some(text)), &Recorder::default());
        panel.notice.expect("a notice")
    };

    let only_held = text(vec![bar(
        "Held",
        &[("Pw", send(&format!("{{vault:{}}}", held.0)))],
    )]);
    assert_eq!(import(only_held), "Imported 1 button bar");

    let two_missing = text(vec![bar(
        "Gone",
        &[
            (
                "Pw",
                send(&format!("{{vault:{0}}}{{vault-user:{0}}}", absent.0)),
            ),
            ("User", send(&format!("{{vault-user:{}}}", also_absent.0))),
            ("Held", send(&format!("{{vault:{}}}", held.0))),
        ],
    )]);
    let notice = import(two_missing);
    assert_eq!(
        notice,
        format!(
            "Imported 1 button bar; {}",
            strings::button_bars_imported_missing(2)
        )
    );
    assert!(notice.contains("2 credentials"), "{notice}");
}

#[test]
fn a_click_writes_the_resolved_string_to_the_active_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ping = bar("Diag", &[("Ping", send("ping {host}\\r{key:ctrl-c}"))]);
    let mut panel = panel_with(&dir, vec![ping]);
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(sink.written(), b"ping 10.0.0.1\r\x03");
    assert_eq!(panel.notice, None);
}

#[test]
fn a_vault_reference_is_written_to_the_transport_but_not_shown_anywhere_else() {
    let dir = tempfile::tempdir().expect("tempdir");
    let credential = CredentialRef::random();
    let login = bar(
        "Login",
        &[("Password", send(&format!("{{vault:{}}}\\r", credential.0)))],
    );
    let mut panel = panel_with(&dir, vec![login]);
    panel.secrets = Box::new(OneCredential(credential));
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(sink.written(), format!("{PASSWORD}\r").into_bytes());
    // The strings the panel keeps or would log carry no secret.
    assert_eq!(panel.notice, None);
    let stored = std::fs::read_dir(dir.path().join("button-bars"))
        .expect("bar dir")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .map(|path| std::fs::read_to_string(path).expect("read"))
        .collect::<String>();
    assert!(
        stored.contains(&credential.0.to_string()),
        "the reference is stored"
    );
    assert!(!stored.contains(PASSWORD));
}

#[test]
fn a_click_without_a_connected_session_sends_nothing_and_says_why() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Diag", &[("Ping", send("ping"))])]);
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);

    assert!(sink.written().is_empty());
    assert_eq!(
        panel.notice.as_deref(),
        Some(strings::button_bars_refusal(Reason::NoTab))
    );
}

#[test]
fn a_delay_splits_the_send_and_the_rest_is_resolved_only_when_resumed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let credential = CredentialRef::random();
    let seq = bar(
        "Seq",
        &[(
            "Seq",
            send(&format!("a{{delay:1s}}{{vault:{}}}", credential.0)),
        )],
    );
    let mut panel = panel_with(&dir, vec![seq]);
    panel.secrets = Box::new(OneCredential(credential));
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();
    let mut context = active(None).context;
    context.now = DateTime::from_unix(0);
    let plan = SendPlan {
        tab: active(None).tab,
        kind: TabKind::Terminal,
        context,
        answers: PromptAnswers::default(),
        text: EscapedString::parse(&format!("a{{delay:1s}}{{vault:{}}}", credential.0))
            .expect("parses"),
        next: 0,
        asked_unlock: false,
        reader: Reader::Attended,
        links: None,
    };

    let _pause = panel.run(plan.clone(), &sink);
    assert_eq!(
        sink.written(),
        b"a",
        "only the part before the delay is written"
    );

    let mut resume = plan;
    resume.next = 2;
    let _ = panel.run(resume, &sink);
    assert_eq!(sink.written(), format!("a{PASSWORD}").into_bytes());
}

/// `plan` as the [`Message::Resume`] after the delay before chunk `next` carries it.
fn resumed(plan: &SendPlan, next: usize) -> Message {
    Message::Resume(SendPlan {
        next,
        ..plan.clone()
    })
}

#[test]
fn a_press_on_a_tab_a_script_holds_sends_nothing_and_says_why() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Net", &[("Up", send("up"))])]);
    panel.set_active(Some(active(None)));
    let sink = Recorder::with_sessions(vec![active(None)]);
    sink.held
        .borrow_mut()
        .insert(TabId::test(1), "wait.lua".into());

    let _ = panel.update(Message::Pressed(0), &sink);

    assert!(sink.written().is_empty());
    assert_eq!(
        panel.notice(),
        Some(strings::scripts_tab_busy("wait.lua").as_str())
    );

    sink.held.borrow_mut().clear();
    let _ = panel.update(Message::Pressed(0), &sink);
    assert_eq!(sink.written(), b"up", "released: the press goes through");
}

#[test]
fn a_delayed_chunk_stops_at_a_tab_that_became_held() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (first, _) = two_delayed_plans();
    let mut panel = panel_with(&dir, Vec::new());
    let sink = Recorder::default();
    let _ = panel.run(first.clone(), &sink);
    assert_eq!(sink.written(), b"a");

    sink.held
        .borrow_mut()
        .insert(TabId::test(1), "wait.lua".into());
    let _ = panel.update(resumed(&first, 2), &sink);

    assert_eq!(sink.written(), b"a", "the rest is not written");
    assert_eq!(
        panel.notice(),
        Some(strings::scripts_tab_busy("wait.lua").as_str())
    );
}

/// Two strings of two buttons on one tab: the first waits twice, the second once.
fn two_delayed_plans() -> (SendPlan, SendPlan) {
    let plan = |text| {
        SendPlan::new(
            &active(None),
            TabKind::Terminal,
            EscapedString::parse(text).expect("parses"),
        )
    };
    (plan("a{delay:10ms}b{delay:10ms}c"), plan("x{delay:10ms}y"))
}

#[test]
fn a_delay_that_ends_under_a_modal_writes_only_after_it_closes_and_in_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (first, second) = two_delayed_plans();

    // Without a modal: each resume writes at once.
    let mut panel = panel_with(&dir, Vec::new());
    let straight = Recorder::default();
    let _ = panel.run(first.clone(), &straight);
    let _ = panel.run(second.clone(), &straight);
    let _ = panel.update(resumed(&first, 2), &straight);
    let _ = panel.update(resumed(&second, 2), &straight);
    let _ = panel.update(resumed(&first, 4), &straight);
    assert_eq!(straight.written(), b"axbyc");

    let mut panel = panel_with(&dir, Vec::new());
    let sink = Recorder::default();
    let _ = panel.run(first.clone(), &sink);
    let _ = panel.run(second.clone(), &sink);
    assert_eq!(sink.written(), b"ax");

    let opened = panel.update(Message::ModalChanged(true), &sink);
    assert_eq!(opened.units(), 0);
    for resume in [resumed(&first, 2), resumed(&second, 2)] {
        assert_eq!(panel.update(resume, &sink).units(), 0, "no further timer");
    }
    assert_eq!(sink.written(), b"ax", "nothing is written behind the modal");
    assert_eq!(panel.modal.held(), 2);
    let _ = panel.update(Message::Reload, &sink);
    assert_eq!(panel.modal.held(), 2, "a reload keeps the held sends");

    let released = panel.update(Message::ModalChanged(false), &sink);
    assert_eq!(sink.written(), b"axby", "in the order the delays ended");
    assert_eq!(
        released.units(),
        1,
        "the first string waits for its second delay on the timer again"
    );
    assert_eq!(panel.modal.held(), 0);
    let _ = panel.update(Message::ModalChanged(false), &sink);
    assert_eq!(sink.written(), b"axby", "nothing is released twice");

    let _ = panel.update(resumed(&first, 4), &sink);
    assert_eq!(
        sink.written(),
        straight.written(),
        "the bytes of a run with no modal"
    );
    assert_eq!(panel.notice, None);
}

/// A sink whose tabs have all closed.
struct NoTabs;

impl SendSink for NoTabs {
    fn kind(&self, _tab: TabId) -> Option<TabKind> {
        None
    }

    fn send(&self, _tab: TabId, _bytes: &[u8]) -> bool {
        false
    }

    fn type_pieces(&self, _tab: TabId, _pieces: &[Piece<'_>]) -> Result<usize, Refusal> {
        Err(Refusal::NotConnected)
    }

    fn session(&self, _tab: TabId) -> Option<ActiveSession> {
        None
    }
}

#[test]
fn the_panel_names_the_tab_it_sends_to_unless_a_group_decides_or_there_is_none() {
    use crate::credential_origin::probe::texts;

    let dir = tempfile::tempdir().expect("tempdir");
    let line = strings::button_bars_target("lab router");
    let shows = |panel: &ButtonBarPanel| texts(panel.content()).contains(&line);

    let mut panel = panel_with(&dir, vec![bar("Net", &[("Up", send("up"))])]);
    assert!(!shows(&panel), "no target: nothing extra");
    panel.set_active(Some(active(None)));
    panel.set_target_title(Some("lab router".into()));
    assert!(shows(&panel));
    panel.set_target_title(Some("lab switch".into()));
    assert!(!shows(&panel), "the line follows the pushed title");

    let ids = [SessionId::random(), SessionId::random()];
    let members = [
        member(1, "sw1", ids[0], true),
        member(2, "sw2", ids[1], true),
    ];
    let mut grouped = group_panel(&dir, Vec::new(), &members, &ids);
    grouped.set_target_title(Some("lab router".into()));
    assert!(!shows(&grouped), "a group send decides the targets");
}

#[test]
fn a_click_confirmed_in_the_panels_popup_writes_after_the_sends_held_behind_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 1);
    let ids = [SessionId::random(), SessionId::random()];
    let members = [
        member(1, "sw1", ids[0], true),
        member(2, "sw2", ids[1], true),
    ];
    let mut panel = group_panel(
        &dir,
        vec![bar("Diag", &[("Go", send("go"))])],
        &members,
        &ids,
    );
    let sink = Recorder::with_sessions(members.to_vec());
    let (first, second) = two_delayed_plans();
    let _ = panel.run(first.clone(), &sink);
    let _ = panel.run(second.clone(), &sink);
    let _ = panel.update(Message::ModalChanged(true), &sink);
    for resume in [resumed(&first, 2), resumed(&second, 2)] {
        let _ = panel.update(resume, &sink);
    }
    assert_eq!(panel.modal.held(), 2);
    assert_eq!(sink.written_to(TabId::test(1)), b"ax");

    let _ = panel.update(Message::Pressed(0), &sink);
    assert!(panel.pending.is_some(), "the click asks first");
    let _ = panel.update(Message::Confirmed, &sink);

    assert_eq!(
        sink.written_to(TabId::test(1)),
        b"axbygo",
        "the held chunks go before the confirmed click"
    );
    assert_eq!(sink.written_to(TabId::test(2)), b"go");
    assert_eq!(panel.modal.held(), 0);
    let _ = panel.update(Message::ModalChanged(false), &sink);
    assert_eq!(
        sink.written_to(TabId::test(1)),
        b"axbygo",
        "closing the modal releases nothing twice"
    );
}

#[test]
fn a_held_send_whose_tab_closed_fails_like_any_resumed_send() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (first, _) = two_delayed_plans();
    let mut panel = panel_with(&dir, Vec::new());
    let _ = panel.update(resumed(&first, 2), &NoTabs);
    let unheld = panel.notice.take();
    assert_eq!(unheld.as_deref(), Some(strings::BUTTON_BARS_SEND_FAILED));

    let _ = panel.update(Message::ModalChanged(true), &NoTabs);
    let _ = panel.update(resumed(&first, 2), &NoTabs);
    assert_eq!(panel.notice, None, "held, not tried yet");
    let released = panel.update(Message::ModalChanged(false), &NoTabs);

    assert_eq!(panel.notice, unheld);
    assert_eq!(released.units(), 0, "dropped: no timer for the rest");
    assert_eq!(panel.modal.held(), 0);
}

#[test]
fn prompts_are_asked_once_and_the_answer_is_sent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vlan = bar(
        "Net",
        &[("VLAN", send("vlan {prompt:Id|10} {prompt:Id|20}\\r"))],
    );
    let mut panel = panel_with(&dir, vec![vlan]);
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);
    assert!(
        sink.written().is_empty(),
        "nothing is sent before the answer"
    );
    let pending = panel.pending.as_ref().expect("asks");
    assert_eq!(pending.prompts.len(), 1, "one prompt per label");
    assert_eq!(
        pending
            .values
            .iter()
            .map(|value| value.as_str())
            .collect::<Vec<_>>(),
        ["10"]
    );

    let _ = panel.update(Message::PromptEdited(0, "42".into()), &sink);
    let _ = panel.update(Message::PromptSubmitted, &sink);

    assert_eq!(sink.written(), b"vlan 42 42\r");
    assert!(panel.pending.is_none());
}

/// The typed values are held in wiping types and never printed.
#[test]
fn typed_prompt_values_are_zeroizing_and_never_show_up_in_debug_output() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &[T]) {}
    let printed = format!("{:?}", Message::PromptEdited(0, "hunter2".into()));
    assert!(!printed.contains("hunter2"), "{printed}");

    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Net", &[("V", send("{prompt:Id}"))])]);
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();
    let _ = panel.update(Message::Pressed(0), &sink);
    let _ = panel.update(Message::PromptEdited(0, "hunter2".into()), &sink);
    let pending = panel.pending.as_ref().expect("asks");
    assert_zeroize_on_drop(&pending.values);
    assert_eq!(pending.values[0].as_str(), "hunter2");
}

#[test]
fn cancelling_a_prompt_sends_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Net", &[("V", send("{prompt:Id}"))])]);
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);
    let _ = panel.update(Message::PromptCancelled, &sink);

    assert!(sink.written().is_empty());
    assert!(panel.pending.is_none());
}

/// The bounds of every focusable control, in tree order.
#[derive(Default)]
struct Bounds(Vec<iced::Rectangle>);

impl iced::advanced::widget::Operation for Bounds {
    fn focusable(
        &mut self,
        _: Option<&widget::Id>,
        bounds: iced::Rectangle,
        _: &mut dyn iced::advanced::widget::operation::Focusable,
    ) {
        self.0.push(bounds);
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        operate(self);
    }
}

fn bounds_of(view: Element<'_, Message>, size: iced::Size) -> Vec<iced::Rectangle> {
    let mut probe = crate::panels::focus_probe::Probe::sized(view, size);
    let mut bounds = Bounds::default();
    probe.operate(&mut bounds);
    bounds.0
}

/// What Enter presses on each enabled control of `view`, as debug text.
fn presses<M: std::fmt::Debug + 'static>(view: Element<'_, M>) -> Vec<String> {
    crate::panels::focus_probe::Probe::new(view)
        .activate_each(iced::keyboard::key::Named::Enter)
        .into_iter()
        .map(|messages| {
            let named: Vec<String> = messages.iter().map(|m| format!("{m:?}")).collect();
            named.join(", ")
        })
        .collect()
}

#[test]
fn a_clicked_bar_button_sends_once_and_space_does_not_send_it_again() {
    use crate::panels::focus_probe::Probe;
    use iced::keyboard::key::Named;
    use iced::mouse;

    let dir = tempfile::tempdir().expect("tempdir");
    let bar = bar("Net", &[("Go", send("go"))]);
    let mut panel = panel_with(&dir, Vec::new());
    panel.set_active(Some(active(None)));
    let mut probe = Probe::new(iced::widget::row(panel.button_items(&bar)).into());

    let click = [
        iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
    ];
    let clicked = probe.send_at(&click, iced::Point::new(8.0, 8.0));
    assert_eq!(format!("{clicked:?}"), "[Pressed(0)]");
    assert_eq!(probe.focused(), None, "a click leaves no focus ring");
    assert!(
        probe.tap(Named::Space).is_empty(),
        "Space does not repeat it"
    );

    // Tab then Space still sends.
    probe.apply(iced::widget::operation::focus_next::<()>());
    assert_eq!(format!("{:?}", probe.tap(Named::Space)), "[Pressed(0)]");
}

#[test]
fn the_header_holds_the_bar_wide_actions_and_the_body_the_actions_of_the_shown_bar() {
    use crate::credential_origin::probe::texts;

    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Go", send("go"))]);
    let lab_id = lab.id;
    let mut panel = panel_with(&dir, vec![lab]);
    panel.set_active(Some(active(None)));

    let header = PanelHost::header_actions(&panel).expect("header controls");
    assert_eq!(
        texts(header),
        [
            strings::BUTTON_BARS_USE_DEFAULT,
            strings::BUTTON_BARS_EXPORT,
            strings::BUTTON_BARS_IMPORT,
            strings::BUTTON_BARS_EDIT
        ]
    );
    let body = texts(PanelHost::view(&panel));
    for label in [
        strings::BUTTON_BARS_MAKE_DEFAULT,
        strings::BUTTON_BARS_EDIT_BAR,
    ] {
        assert!(body.contains(&label.to_owned()), "{label}: {body:?}");
    }
    for label in [
        strings::BUTTON_BARS_USE_DEFAULT,
        strings::BUTTON_BARS_EXPORT,
        strings::BUTTON_BARS_IMPORT,
        strings::BUTTON_BARS_EDIT,
    ] {
        assert!(
            !body.contains(&label.to_owned()),
            "{label} is in the header"
        );
    }

    // Use default waits for a per-session choice; the rest act on the shown bar.
    let header = presses(PanelHost::header_actions(&panel).expect("header controls"));
    assert_eq!(
        header,
        [
            "ButtonBar(Export)",
            "ButtonBar(Import)",
            "ButtonBar(EditBars)"
        ]
    );
    let body = presses(panel.content());
    assert!(body.contains(&"MakeDefault".to_owned()), "{body:?}");
    assert!(body.contains(&format!("EditBar({lab_id:?})")), "{body:?}");

    let session = SessionId::random();
    panel.set_active(Some(active(Some(session))));
    panel.assignments.set_override(session, lab_id);
    let header = presses(PanelHost::header_actions(&panel).expect("header controls"));
    assert_eq!(header[0], "ButtonBar(UseDefault)");
}

#[test]
fn without_a_bar_only_import_and_edit_bars_are_available() {
    let dir = tempfile::tempdir().expect("tempdir");
    let panel = panel_with(&dir, Vec::new());

    let header = presses(PanelHost::header_actions(&panel).expect("header controls"));
    assert_eq!(header, ["ButtonBar(Import)", "ButtonBar(EditBars)"]);
    let body = presses(panel.content());
    assert!(
        !body
            .iter()
            .any(|p| p.contains("MakeDefault") || p.contains("EditBar(")),
        "{body:?}"
    );
}

#[test]
fn the_bar_select_make_default_and_edit_bar_share_the_first_line() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Lab", &[("Go", send("go"))])]);
    panel.set_active(Some(active(None)));

    let bounds = bounds_of(panel.content(), iced::Size::new(600.0, 300.0));

    let [select, make_default, edit_bar, ..] = bounds[..] else {
        panic!("select, Make default, Edit bar and the bar's buttons: {bounds:?}");
    };
    let middle = |b: iced::Rectangle| b.y + b.height / 2.0;
    assert!((middle(select) - middle(make_default)).abs() < 0.5);
    assert!((middle(make_default) - middle(edit_bar)).abs() < 0.5);
    assert!(select.x < make_default.x && make_default.x < edit_bar.x);
    assert!(
        edit_bar.x + edit_bar.width > 590.0 - 8.0,
        "the buttons sit at the end of the line"
    );
}

#[test]
fn the_buttons_run_down_and_continue_in_columns_to_the_right() {
    let dir = tempfile::tempdir().expect("tempdir");
    let many: Vec<(String, ButtonAction)> = (0..40).map(|n| (format!("B{n}"), send("x"))).collect();
    let refs: Vec<(&str, ButtonAction)> = many
        .iter()
        .map(|(label, action)| (label.as_str(), action.clone()))
        .collect();
    let mut panel = panel_with(&dir, vec![bar("Lab", &refs), bar("Few", &refs[..3])]);
    panel.set_active(Some(active(None)));
    let size = iced::Size::new(500.0, 200.0);
    let pick = |panel: &mut ButtonBarPanel, name: &str| {
        let id = panel
            .bars
            .iter()
            .find(|bar| bar.name == name)
            .map(|bar| bar.id)
            .expect("bar");
        let choice = BarChoice {
            id,
            name: name.into(),
        };
        let _ = panel.update(Message::BarPicked(choice), &Recorder::default());
    };
    pick(&mut panel, "Lab");
    let buttons = |panel: &ButtonBarPanel, count: usize| {
        let bounds = bounds_of(panel.content(), size);
        bounds[bounds.len() - count..].to_vec()
    };

    let columns = buttons(&panel, 40);
    let mut xs: Vec<f32> = columns.iter().map(|b| b.x).collect();
    xs.dedup_by(|a, b| (*a - *b).abs() < 0.5);
    assert!(xs.len() > 1, "more than one column: {xs:?}");
    assert!(xs.windows(2).all(|pair| pair[0] < pair[1]), "left to right");
    assert!(
        columns.iter().all(|b| b.y + b.height <= size.height),
        "no button crosses the drawer's bottom"
    );
    assert!(columns[1].y > columns[0].y, "the first column runs down");

    pick(&mut panel, "Few");
    let few = buttons(&panel, 3);
    assert!(
        few.iter().all(|b| (b.x - few[0].x).abs() < 0.5),
        "one column"
    );
}

#[test]
fn a_plain_press_is_an_attempt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Net", &[("Go", send("go"))])]);
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();
    assert!(!panel.take_acted(), "nothing pressed yet");

    let _ = panel.update(Message::Pressed(0), &sink);
    assert!(panel.take_acted());
    assert!(!panel.take_acted(), "asking clears it");

    let _ = panel.update(Message::Tick, &sink);
    assert!(!panel.take_acted(), "other messages are not attempts");
}

#[test]
fn a_press_with_no_session_to_send_to_is_not_an_attempt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Net", &[("Go", send("go"))])]);
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);

    assert!(!panel.take_acted());
    assert_eq!(
        panel.notice.as_deref(),
        Some(strings::button_bars_refusal(Reason::NoTab))
    );
}

#[test]
fn a_prompt_is_an_attempt_only_once_it_is_submitted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Net", &[("V", send("{prompt:Id}"))])]);
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);
    assert!(!panel.take_acted(), "the question is open");
    let _ = panel.update(Message::PromptCancelled, &sink);
    assert!(!panel.take_acted(), "cancelled");

    let _ = panel.update(Message::Pressed(0), &sink);
    let _ = panel.update(Message::PromptSubmitted, &sink);
    assert!(panel.take_acted());
}

#[test]
fn a_group_send_is_an_attempt_only_once_it_is_confirmed() {
    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 1);
    let ids = [SessionId::random(), SessionId::random()];
    let members = [
        member(1, "sw1", ids[0], true),
        member(2, "sw2", ids[1], true),
    ];
    let mut panel = group_panel(
        &dir,
        vec![bar("Diag", &[("Go", send("go"))])],
        &members,
        &ids,
    );
    let sink = Recorder::with_sessions(members.to_vec());

    let _ = panel.update(Message::Pressed(0), &sink);
    assert!(panel.pending.is_some() && !panel.take_acted(), "asks first");
    let _ = panel.update(Message::PromptCancelled, &sink);
    assert!(!panel.take_acted(), "declined");

    let _ = panel.update(Message::Pressed(0), &sink);
    let _ = panel.update(Message::Confirmed, &sink);
    assert!(panel.take_acted());
}

#[test]
fn a_vault_locked_send_and_a_script_hook_are_attempts() {
    let mut rig = LockedRig::new("a{vault:ID}", false, false);
    let sink = Recorder::default();
    let _ = rig.panel.update(Message::Pressed(0), &sink);
    assert!(rig.panel.take_acted(), "asking to unlock is an attempt");

    let dir = tempfile::tempdir().expect("tempdir");
    let hook = ButtonAction::RunScriptHook(ScriptHookId("backup".into()));
    let mut panel = panel_with(&dir, vec![bar("Ops", &[("Backup", hook)])]);
    let _ = panel.update(Message::Pressed(0), &sink);
    assert!(panel.take_acted(), "a hook the engine refused");
    panel.set_hooks(Box::new(RecordingHooks::default()));
    let _ = panel.update(Message::Pressed(0), &sink);
    assert!(panel.take_acted(), "a hook that ran");
}

#[test]
fn invoke_is_not_a_click() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ops = bar("Ops", &[("Go", send("go"))]);
    let ops_id = ops.id;
    let mut panel = panel_with(&dir, vec![ops]);
    let sink = Recorder::with_sessions(vec![active(None)]);

    let _ = panel
        .invoke(TabId::test(1), ops_id, 0, None, &VaultAccess::none(), &sink)
        .expect("invoked");

    assert!(!panel.take_acted(), "automation never closes the drawer");
}

#[test]
fn a_script_hook_click_reports_the_engine_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let hook = ButtonAction::RunScriptHook(ScriptHookId("backup".into()));
    let mut panel = panel_with(&dir, vec![bar("Ops", &[("Backup", hook)])]);
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(
        panel.notice.as_deref(),
        Some("The script engine is not available")
    );
    assert!(sink.written().is_empty());
}

#[test]
fn a_session_override_changes_only_that_sessions_bar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (lab, prod) = (bar("Lab", &[]), bar("Prod", &[]));
    let (lab_id, prod_id) = (lab.id, prod.id);
    let mut panel = panel_with(&dir, vec![lab, prod]);
    let (one, two) = (SessionId::random(), SessionId::random());
    let sink = Recorder::default();
    panel.assignments.default_bar = Some(lab_id);

    panel.set_active(Some(active(Some(one))));
    let _ = panel.update(
        Message::BarPicked(BarChoice {
            id: prod_id,
            name: "Prod".into(),
        }),
        &sink,
    );

    assert_eq!(panel.shown().map(|bar| bar.id), Some(prod_id));
    panel.set_active(Some(active(Some(two))));
    assert_eq!(panel.shown().map(|bar| bar.id), Some(lab_id));

    panel.set_active(Some(active(Some(one))));
    let _ = panel.update(Message::UseDefault, &sink);
    assert_eq!(panel.shown().map(|bar| bar.id), Some(lab_id));
}

#[test]
fn assignments_and_bars_are_read_back_when_the_panel_reopens() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let lab_id = lab.id;
    let mut panel = panel_with(&dir, vec![lab]);
    let session = SessionId::random();
    panel.assignments.set_override(session, lab_id);
    panel.save_assignments();

    let mut reopened = ButtonBarPanel::default();
    reopened.open(dir.path(), dir.path(), VaultSlot::default());
    reopened.set_active(Some(active(Some(session))));

    assert_eq!(reopened.shown().map(|bar| bar.id), Some(lab_id));
    assert_eq!(reopened.notice, None);
}

#[test]
fn an_exported_bar_imports_into_a_fresh_install_and_resolves_against_its_vault() {
    let credential = CredentialRef::random();
    let source_dir = tempfile::tempdir().expect("tempdir");
    let login = bar(
        "Login",
        &[("Password", send(&format!("{{vault:{}}}\\r", credential.0)))],
    );
    let panel = panel_with(&source_dir, vec![login]);
    let exported = BarExport::from_bars(panel.bars.iter())
        .to_toml()
        .expect("export");
    assert!(!exported.contains(PASSWORD), "an export holds no secret");

    // A fresh install with an empty vault: the reference is kept but cannot resolve.
    let fresh_dir = tempfile::tempdir().expect("tempdir");
    let mut fresh = panel_with(&fresh_dir, Vec::new());
    fresh.set_active(Some(active(None)));
    let _ = fresh.update(Message::ClipboardRead(Some(exported)), &Recorder::default());
    assert_eq!(fresh.notice.as_deref(), Some("Imported 1 button bar"));
    let sink = Recorder::default();
    let _ = fresh.update(Message::Pressed(0), &sink);
    assert!(sink.written().is_empty());
    assert_eq!(
        fresh.notice.as_deref(),
        Some("The vault is locked or not available")
    );

    // Once the vault holds the credential, the same button writes the password.
    fresh.secrets = Box::new(OneCredential(credential));
    let _ = fresh.update(Message::Pressed(0), &sink);
    assert_eq!(sink.written(), format!("{PASSWORD}\r").into_bytes());
    assert_eq!(
        fresh.assignments.default_bar,
        fresh.bars.first().map(|bar| bar.id),
        "the first imported bar becomes the default"
    );
}

#[test]
fn importing_a_bar_with_an_unknown_hook_adds_nothing_and_says_why() {
    let dir = tempfile::tempdir().expect("tempdir");
    let hook = ButtonAction::RunScriptHook(ScriptHookId("backup".into()));
    let text = BarExport::from_bars([&bar("Ops", &[("Backup", hook)])])
        .to_toml()
        .expect("export");
    let mut panel = panel_with(&dir, Vec::new());

    let _ = panel.update(Message::ClipboardRead(Some(text)), &Recorder::default());

    assert!(panel.bars.is_empty());
    assert!(
        panel
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("backup") && notice.contains("Not imported"))
    );
}

fn member(n: u64, name: &str, session: SessionId, connected: bool) -> ActiveSession {
    let mut member = active(Some(session));
    member.tab = TabId::test(n);
    member.connected = connected;
    member.context.session = name.into();
    member.context.host = Some(format!("10.0.0.{n}"));
    member
}

/// A panel whose "Send to" is a saved group of `group_sessions`, with `members` open.
fn group_panel(
    dir: &tempfile::TempDir,
    bars: Vec<ButtonBar>,
    members: &[ActiveSession],
    group_sessions: &[SessionId],
) -> ButtonBarPanel {
    let mut panel = panel_with(dir, bars);
    let group = BroadcastGroup {
        id: BroadcastGroupId::random(),
        name: "Core".into(),
        session_ids: group_sessions.to_vec(),
        schema_version: BroadcastGroup::SCHEMA_VERSION,
    };
    TypedStore::<BroadcastGroup>::open(dir.path(), 3)
        .expect("group store")
        .save(&group)
        .expect("save group");
    let mut open = OpenTabs::default();
    open.context.saved_sessions = members
        .iter()
        .filter_map(|member| Some((member.tab, member.session?)))
        .collect();
    panel.set_open(open);
    panel.refresh_groups();
    let _ = panel.update(
        Message::SendToPicked(SendChoice::Group(group.id, group.name)),
        &Recorder::default(),
    );
    panel
}

fn set_threshold(dir: &tempfile::TempDir, threshold: usize) {
    SingletonStore::<BroadcastPrefs>::open(dir.path(), PREFS_FILE, 3)
        .expect("prefs store")
        .save(&BroadcastPrefs {
            confirm_threshold: threshold,
            ..BroadcastPrefs::default()
        })
        .expect("save prefs");
}

#[test]
fn a_group_plan_has_one_plan_per_connected_target_and_names_the_rest() {
    let text = EscapedString::parse("ping {host}\\r").expect("parses");
    let targets = [
        member(1, "sw1", SessionId::random(), true),
        member(2, "sw2", SessionId::random(), false),
        member(3, "sw3", SessionId::random(), true),
    ];

    let send = GroupSend::plan(&text, &targets, Vec::new());

    assert_eq!(
        send.plans.iter().map(|plan| plan.tab).collect::<Vec<_>>(),
        [TabId::test(1), TabId::test(3)]
    );
    assert_eq!(send.not_connected, ["sw2"]);
    let prefs = |confirm_threshold| BroadcastPrefs {
        confirm_threshold,
        ..BroadcastPrefs::default()
    };
    assert!(
        !send.needs_confirmation(&prefs(2)),
        "two sessions are not more than two"
    );
    assert!(
        send.needs_confirmation(&prefs(1)),
        "the disconnected target does not count, the two connected ones do"
    );
}

#[test]
fn a_group_click_resolves_the_string_per_session_and_skips_the_disconnected() {
    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 5);
    let ids: Vec<_> = (0..4).map(|_| SessionId::random()).collect();
    let members = [
        member(1, "sw1", ids[0], true),
        member(2, "sw2", ids[1], true),
        member(3, "sw3", ids[2], false),
    ];
    // The group also names a saved session that has no open tab, and a tab is open that
    // the group does not name.
    let mut panel = group_panel(
        &dir,
        vec![bar("Diag", &[("Ping", send("ping {host} {session}\\r"))])],
        &members,
        &[ids[0], ids[1], ids[2], ids[3]],
    );
    let outsider = member(4, "sw4", SessionId::random(), true);
    let sink = Recorder::with_sessions(vec![
        members[0].clone(),
        members[1].clone(),
        members[2].clone(),
        outsider,
    ]);

    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(sink.written_to(TabId::test(1)), b"ping 10.0.0.1 sw1\r");
    assert_eq!(sink.written_to(TabId::test(2)), b"ping 10.0.0.2 sw2\r");
    assert!(sink.written_to(TabId::test(3)).is_empty());
    assert!(sink.written_to(TabId::test(4)).is_empty());
    assert_eq!(
        panel.notice.as_deref(),
        Some("Sent to 2 sessions; not connected: sw3")
    );
}

fn vnc_member(n: u64, name: &str, session: SessionId) -> ActiveSession {
    let mut member = member(n, name, session, true);
    member.focus = FocusKind::Vnc;
    member
}

fn typed_text(pieces: &[Piece<'static>]) -> String {
    pieces
        .iter()
        .map(|piece| match piece {
            Piece::Text(text) => text.to_string(),
            Piece::Key(key) => format!("{{{key}}}"),
        })
        .collect()
}

#[test]
fn a_click_on_a_vnc_tab_types_its_text_and_keys_and_writes_no_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let credential = CredentialRef::random();
    let login = bar(
        "Login",
        &[(
            "Login",
            send(&format!(
                "ls {{host}}{{key:ctrl-c}}{{vault:{}}}\\r",
                credential.0
            )),
        )],
    );
    let mut panel = panel_with(&dir, vec![login]);
    panel.secrets = Box::new(OneCredential(credential));
    let mut tab = active(None);
    tab.focus = FocusKind::Vnc;
    panel.set_active(Some(tab));
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);

    assert!(sink.written().is_empty(), "a desktop gets keys, not bytes");
    let typed = sink.typed.borrow();
    assert_eq!(typed.len(), 1);
    assert_eq!(
        typed_text(&typed[0].1),
        format!("ls 10.0.0.1{{ctrl-c}}{PASSWORD}\r")
    );
    assert_eq!(panel.notice, None);
}

#[test]
fn a_click_on_a_tab_that_refuses_input_fails_with_the_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Diag", &[("Ping", send("ping"))])]);
    let mut tab = active(None);
    tab.focus = FocusKind::Vnc;
    panel.set_active(Some(tab));
    let sink = Recorder {
        refusal: Some(Refusal::ViewOnly),
        ..Recorder::default()
    };

    let _ = panel.update(Message::Pressed(0), &sink);

    assert!(sink.typed.borrow().is_empty());
    assert_eq!(
        panel.notice.as_deref(),
        Some(strings::desktop_send_refused(false, Refusal::ViewOnly).as_str())
    );
}

#[test]
fn a_group_of_a_terminal_and_a_vnc_tab_gets_bytes_and_keys_and_the_confirmation_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 1);
    let ids = [SessionId::random(), SessionId::random()];
    let members = [
        member(1, "sw1", ids[0], true),
        vnc_member(2, "desk", ids[1]),
    ];
    let mut panel = group_panel(
        &dir,
        vec![bar("Diag", &[("Ping", send("ping\\r"))])],
        &members,
        &ids,
    );
    let sink = Recorder::with_sessions(members.to_vec());

    let _ = panel.update(Message::Pressed(0), &sink);

    let asked = panel.pending.as_ref().expect("asks first").send.desktops();
    assert_eq!(asked, 1);
    assert!(
        strings::button_bars_confirm_title("Ping", 2, asked)
            .contains(strings::DESKTOP_TYPED_KEYS_HINT)
    );
    let _ = panel.update(Message::Confirmed, &sink);
    assert_eq!(sink.written_to(TabId::test(1)), b"ping\r");
    assert!(sink.written_to(TabId::test(2)).is_empty());
    let typed = sink.typed.borrow();
    assert_eq!(typed.len(), 1);
    assert_eq!(typed[0].0, TabId::test(2));
    assert_eq!(typed_text(&typed[0].1), "ping\r");
}

#[test]
fn a_group_of_a_terminal_a_vnc_and_an_rdp_tab_reaches_all_three() {
    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 1);
    let ids = [
        SessionId::random(),
        SessionId::random(),
        SessionId::random(),
    ];
    let mut rdp = vnc_member(3, "win", ids[2]);
    rdp.focus = FocusKind::Rdp;
    let members = [
        member(1, "sw1", ids[0], true),
        vnc_member(2, "desk", ids[1]),
        rdp,
    ];
    let mut panel = group_panel(
        &dir,
        vec![bar("Diag", &[("Ping", send("ping\r"))])],
        &members,
        &ids,
    );
    let sink = Recorder::with_sessions(members.to_vec());

    let _ = panel.update(Message::Pressed(0), &sink);

    let asked = panel.pending.as_ref().expect("asks first").send.desktops();
    assert_eq!(asked, 2, "both desktops count towards the warning");
    let _ = panel.update(Message::Confirmed, &sink);
    assert_eq!(sink.written_to(TabId::test(1)), b"ping\r");
    let typed = sink.typed.borrow();
    let tabs: Vec<_> = typed.iter().map(|(tab, _)| *tab).collect();
    assert_eq!(tabs, [TabId::test(2), TabId::test(3)]);
    assert_eq!(typed_text(&typed[1].1), "ping\r");
    assert_eq!(
        panel.notice.as_deref(),
        Some("Sent to 3 sessions"),
        "no tab of the group takes no text"
    );
}

#[test]
fn a_group_with_a_vnc_tab_under_the_threshold_is_not_asked_about() {
    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 5);
    let ids = [SessionId::random(), SessionId::random()];
    let members = [vnc_member(1, "a", ids[0]), vnc_member(2, "b", ids[1])];
    let mut panel = group_panel(
        &dir,
        vec![bar("Diag", &[("Ping", send("x"))])],
        &members,
        &ids,
    );
    let sink = Recorder::with_sessions(members.to_vec());

    let _ = panel.update(Message::Pressed(0), &sink);

    assert!(panel.pending.is_none());
    assert_eq!(sink.typed.borrow().len(), 2);
}

#[test]
fn a_group_with_no_open_session_sends_nothing_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = group_panel(
        &dir,
        vec![bar("Diag", &[("Ping", send("ping"))])],
        &[],
        &[SessionId::random()],
    );
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);

    assert!(sink.written().is_empty());
    assert_eq!(
        panel.notice.as_deref(),
        Some(strings::BUTTON_BARS_GROUP_NOT_OPEN)
    );
}

#[test]
fn more_sessions_than_the_threshold_wait_for_a_confirmation() {
    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 1);
    let ids = [SessionId::random(), SessionId::random()];
    let members = [
        member(1, "sw1", ids[0], true),
        member(2, "sw2", ids[1], true),
    ];
    let mut panel = group_panel(
        &dir,
        vec![bar("Diag", &[("Ping", send("ping\\r"))])],
        &members,
        &ids,
    );
    let sink = Recorder::with_sessions(members.to_vec());

    let _ = panel.update(Message::Pressed(0), &sink);
    assert!(
        sink.written().is_empty(),
        "nothing is sent before the answer"
    );
    assert!(panel.pending.is_some());
    let _ = panel.update(Message::PromptCancelled, &sink);
    assert!(sink.written().is_empty() && panel.pending.is_none());

    let _ = panel.update(Message::Pressed(0), &sink);
    let _ = panel.update(Message::Confirmed, &sink);
    assert_eq!(sink.written_to(TabId::test(1)), b"ping\r");
    assert_eq!(sink.written_to(TabId::test(2)), b"ping\r");
    assert!(panel.pending.is_none());
}

#[test]
fn a_group_of_two_sessions_asks_at_the_default_and_never_at_zero() {
    let ids = [SessionId::random(), SessionId::random()];
    let members = [
        member(1, "sw1", ids[0], true),
        member(2, "sw2", ids[1], true),
    ];
    for (threshold, asks) in [(None, true), (Some(0), false), (Some(2), false)] {
        let dir = tempfile::tempdir().expect("tempdir");
        if let Some(threshold) = threshold {
            set_threshold(&dir, threshold);
        }
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Ping", send("ping"))])],
            &members,
            &ids,
        );
        let sink = Recorder::with_sessions(members.to_vec());

        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(panel.pending.is_some(), asks, "{threshold:?}");
        assert_eq!(sink.written().is_empty(), asks, "{threshold:?}");
    }
}

#[test]
fn a_group_at_the_threshold_is_sent_without_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 2);
    let ids = [SessionId::random(), SessionId::random()];
    let members = [
        member(1, "sw1", ids[0], true),
        member(2, "sw2", ids[1], true),
    ];
    let mut panel = group_panel(
        &dir,
        vec![bar("Diag", &[("Ping", send("ping"))])],
        &members,
        &ids,
    );
    let sink = Recorder::with_sessions(members.to_vec());

    let _ = panel.update(Message::Pressed(0), &sink);

    assert!(panel.pending.is_none());
    assert_eq!(sink.written(), b"pingping");
}

#[test]
fn a_group_prompt_is_asked_once_and_confirmed_before_it_reaches_every_session() {
    use crate::panels::focus_probe::{Probe, named};

    let dir = tempfile::tempdir().expect("tempdir");
    set_threshold(&dir, 1);
    let ids = [SessionId::random(), SessionId::random()];
    let members = [
        member(1, "sw1", ids[0], true),
        member(2, "sw2", ids[1], true),
    ];
    let mut panel = group_panel(
        &dir,
        vec![bar("Net", &[("VLAN", send("vlan {prompt:Id|10} {host}"))])],
        &members,
        &ids,
    );
    let sink = Recorder::with_sessions(members.to_vec());

    let _ = panel.update(Message::Pressed(0), &sink);
    assert_eq!(panel.pending.as_ref().map(|p| p.prompts.len()), Some(1));
    let _ = panel.update(Message::PromptEdited(0, "42".into()), &sink);
    let to_confirm = panel.update(Message::PromptSubmitted, &sink);
    assert!(sink.written().is_empty(), "the count is still to confirm");
    let pending = panel.pending.as_ref().expect("asks to confirm");
    assert!(pending.prompts.is_empty() && pending.values.is_empty());
    // The confirmation is a popup of its own kind, started on its safe Cancel.
    let mut probe = Probe::new(panel.question().expect("asks").view());
    assert_eq!(probe.apply(to_confirm), 1);
    assert_eq!(probe.focused(), Some(named(popup::focus_id(CONFIRM_POPUP))));
    drop(probe);
    let _ = panel.update(Message::Confirmed, &sink);

    assert_eq!(sink.written_to(TabId::test(1)), b"vlan 42 10.0.0.1");
    assert_eq!(sink.written_to(TabId::test(2)), b"vlan 42 10.0.0.2");
}

#[test]
fn the_prompts_are_a_popup_that_starts_on_the_first_field() {
    use iced::keyboard::key::Named;

    use crate::dialogs::keys::harness::{Ui, press};
    use crate::panels::focus_probe::{Probe, named};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(
        &dir,
        vec![bar("Net", &[("V", send("{prompt:Id} {prompt:Vlan}"))])],
    );
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();
    let stops = |panel: &ButtonBarPanel| Ui::new(panel.content()).focusables().len();
    let before = stops(&panel);

    let focus = panel.update(Message::Pressed(0), &sink);

    assert_eq!(
        stops(&panel),
        before,
        "the panel's buttons stay as they were"
    );
    let mut probe = Probe::new(panel.question().expect("asks").view());
    assert_eq!(probe.apply(focus), 1);
    assert_eq!(
        probe.focused(),
        Some(named(ButtonBarPanel::prompt_field_id(0)))
    );
    drop(probe);

    let mut ui = Ui::new(panel.question().expect("asks").view());
    ui.focus(ButtonBarPanel::prompt_field_id(0));
    let sent = ui.tap(Named::Enter);
    assert!(
        matches!(sent.as_slice(), [Message::PromptSubmitted]),
        "Enter in a field submits: {sent:?}"
    );
    let sent = ui.send(&[press(Named::Escape, false)], None);
    assert!(
        matches!(sent.as_slice(), [Message::PromptCancelled]),
        "{sent:?}"
    );
    assert_eq!(ui.focusables().len(), 4, "two fields, Cancel and Send");
}

#[test]
fn a_confirmation_does_not_answer_a_prompt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar("Net", &[("V", send("{prompt:Id}"))])]);
    panel.set_active(Some(active(None)));
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);
    let _ = panel.update(Message::Confirmed, &sink);

    assert!(sink.written().is_empty());
    assert!(panel.pending.is_some(), "the prompt is still open");
}

#[test]
fn a_deleted_group_falls_back_to_the_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let session = SessionId::random();
    let mut panel = group_panel(
        &dir,
        Vec::new(),
        &[member(1, "sw1", session, true)],
        &[session],
    );
    assert!(matches!(panel.send_to, SendChoice::Group(..)));

    let store = TypedStore::<BroadcastGroup>::open(dir.path(), 3).expect("group store");
    for id in store.list().expect("list") {
        store.delete(id).expect("delete");
    }
    panel.refresh_groups();

    assert_eq!(panel.send_to, SendChoice::ThisSession);
    assert!(panel.groups.is_empty());
}

/// A session window of Session-list mode or a tab of Central mode, as the bar sees them.
mod follow {
    use iced::window;
    use transitus_core::settings::WindowMode;
    use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

    use super::super::*;
    use crate::settings_screen::SettingsModel;
    use crate::window_modes;
    use crate::windows;
    use crate::workspace::Content;

    struct Rig {
        modes: WindowModes,
        settings: SettingsModel,
        _dir: tempfile::TempDir,
    }

    impl Rig {
        fn new(mode: WindowMode) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let settings = SettingsModel::load(dir.path());
            let (mut modes, _open) =
                WindowModes::new(mode, SharedEscapePolicy::new(EscapePolicy::default()));
            let main = modes.main_window();
            if let Some(workspace) = modes.workspace_mut(main) {
                workspace.close_all();
                workspace.take_events();
            }
            Self {
                modes,
                settings,
                _dir: dir,
            }
        }

        fn open(&mut self, title: &str) -> (window::Id, TabId) {
            let content = Content::Placeholder { kind: "x".into() };
            let (placement, _task) = self.modes.open_session(title, None, content);
            (placement.window, placement.tab)
        }

        fn focus(&mut self, id: window::Id) {
            let message =
                window_modes::Message::Window(windows::Message::Event(id, window::Event::Focused));
            let _ = self.modes.update(message, &mut self.settings);
        }

        fn target(&self) -> Option<TabId> {
            ActiveSession::follow_tab(&self.modes)
        }
    }

    #[test]
    fn session_list_mode_follows_the_focused_session_window() {
        let mut rig = Rig::new(WindowMode::SessionList);
        let (first, a) = rig.open("a");
        let (second, b) = rig.open("b");
        assert!(rig.modes.main_workspace().is_none(), "the list has no tabs");

        rig.focus(first);
        assert_eq!(rig.target(), Some(a));
        rig.focus(second);
        assert_eq!(rig.target(), Some(b));
        rig.focus(first);
        assert_eq!(rig.target(), Some(a));
    }

    #[test]
    fn focusing_the_window_without_tabs_keeps_the_last_used_session() {
        let mut rig = Rig::new(WindowMode::SessionList);
        let (first, _a) = rig.open("a");
        let (second, b) = rig.open("b");
        rig.focus(first);
        rig.focus(second);

        let main = rig.modes.main_window();
        rig.focus(main);

        assert_eq!(rig.target(), Some(b), "the most recently used one");
    }

    #[test]
    fn a_focused_window_is_followed_whatever_its_tab_shows() {
        let mut rig = Rig::new(WindowMode::SessionList);
        let (first, _a) = rig.open("a");
        let (second, other) = rig.open("not a session");
        rig.focus(first);
        rig.focus(second);

        assert_eq!(rig.target(), Some(other));
    }

    #[test]
    fn central_mode_follows_the_active_tab_and_never_a_hidden_one() {
        let mut rig = Rig::new(WindowMode::Central);
        let (main, hidden) = rig.open("router");
        let (_, notes) = rig.open("notes");
        rig.focus(main);

        assert_eq!(rig.target(), Some(notes));
        assert_ne!(rig.target(), Some(hidden));
    }
}

#[test]
fn invoke_runs_a_button_of_any_bar_against_the_given_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("lab"))]);
    let prod = bar(
        "Prod",
        &[("Up", send("up")), ("Ping", send("ping {host}\\r"))],
    );
    let prod_id = prod.id;
    let mut panel = panel_with(&dir, vec![lab, prod]);
    panel.set_active(Some(active(None)));
    let other = member(2, "sw2", SessionId::random(), true);
    let sink = Recorder::with_sessions(vec![active(None), other]);
    assert_ne!(panel.shown().map(|bar| bar.id), Some(prod_id));

    let _ = panel
        .invoke(
            TabId::test(2),
            prod_id,
            1,
            None,
            &VaultAccess::none(),
            &sink,
        )
        .expect("invoked");

    assert_eq!(sink.written_to(TabId::test(2)), b"ping 10.0.0.2\r");
    assert!(sink.written_to(TabId::test(1)).is_empty());
    assert_eq!(panel.notice, None, "a call is not a click");
}

#[test]
fn invoke_says_why_a_button_cannot_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ops = bar(
        "Ops",
        &[("Ping", send("ping")), ("Ask", send("{prompt:Id}"))],
    );
    let ops_id = ops.id;
    let mut panel = panel_with(&dir, vec![ops]);
    let offline = member(3, "sw3", SessionId::random(), false);
    let sink = Recorder::with_sessions(vec![active(None), offline]);
    let tab = TabId::test(1);

    let mut invoke = |tab, bar, index| {
        panel
            .invoke(tab, bar, index, None, &VaultAccess::none(), &sink)
            .err()
    };

    assert_eq!(
        invoke(tab, ButtonBarId::random(), 0),
        Some(InvokeError::NoSuchBar)
    );
    assert_eq!(invoke(tab, ops_id, 2), Some(InvokeError::NoSuchButton));
    assert_eq!(
        invoke(TabId::test(9), ops_id, 0),
        Some(InvokeError::NoSuchTab)
    );
    assert_eq!(
        invoke(TabId::test(3), ops_id, 0),
        Some(InvokeError::Refused(Reason::NotConnected))
    );
    assert_eq!(
        invoke(tab, ops_id, 1),
        Some(InvokeError::MissingAnswers(vec!["Id".to_owned()]))
    );
    assert!(sink.written().is_empty(), "a refused call writes nothing");
}

fn answers(given: &[(&str, &str)], use_defaults: bool) -> ButtonAnswers {
    ButtonAnswers::new(
        Some(
            given
                .iter()
                .map(|(label, value)| ((*label).to_owned(), (*value).to_owned()))
                .collect(),
        ),
        use_defaults,
    )
    .expect("valid answers")
}

/// Invokes button 0 of a bar holding `text` on a connected tab and returns what was
/// written or why nothing was.
fn invoke_text(text: &str, given: Option<&ButtonAnswers>) -> Result<Vec<u8>, InvokeError> {
    let dir = tempfile::tempdir().expect("tempdir");
    let ops = bar("Ops", &[("Run", send(text))]);
    let ops_id = ops.id;
    let mut panel = panel_with(&dir, vec![ops]);
    let sink = Recorder::with_sessions(vec![active(None)]);

    let _ = panel.invoke(
        TabId::test(1),
        ops_id,
        0,
        given,
        &VaultAccess::none(),
        &sink,
    )?;

    Ok(sink.written())
}

#[test]
fn invoke_answers_a_prompt_from_the_call_or_from_its_default() {
    let text = "echo {prompt:Name|world}";

    assert_eq!(
        invoke_text(text, Some(&answers(&[("Name", "Rick")], false))),
        Ok(b"echo Rick".to_vec())
    );
    assert_eq!(
        invoke_text(text, Some(&answers(&[], true))),
        Ok(b"echo world".to_vec())
    );
    assert_eq!(
        invoke_text(text, Some(&answers(&[("Name", "")], false))),
        Ok(b"echo ".to_vec()),
        "an empty answer is an answer"
    );
}

#[test]
fn invoke_without_answers_fails_listing_the_unanswered_prompts() {
    let text = "{prompt:Host} {prompt:User|root} {prompt:Port|22}";
    let given = answers(&[("Port", "2222")], false);

    assert_eq!(
        invoke_text(text, None),
        Err(InvokeError::MissingAnswers(vec![
            "Host".to_owned(),
            "User".to_owned(),
            "Port".to_owned()
        ]))
    );
    assert_eq!(
        invoke_text(text, Some(&given)),
        Err(InvokeError::MissingAnswers(vec![
            "Host".to_owned(),
            "User".to_owned()
        ]))
    );
    assert_eq!(
        invoke_text(text, Some(&answers(&[("Port", "2222")], true))),
        Ok(b" root 2222".to_vec())
    );
}

#[test]
fn invoke_refuses_an_answer_the_button_does_not_ask() {
    let unknown = answers(&[("Name", "Rick"), ("Other", "x")], true);

    assert_eq!(
        invoke_text("{prompt:Name}", Some(&unknown)),
        Err(InvokeError::UnknownAnswer("Other".to_owned()))
    );
    assert_eq!(
        invoke_text("plain", Some(&answers(&[("Name", "Rick")], false))),
        Err(InvokeError::UnknownAnswer("Name".to_owned()))
    );
    assert_eq!(
        invoke_text("plain", Some(&answers(&[], true))),
        Ok(b"plain".to_vec()),
        "use_defaults alone is harmless"
    );
}

#[test]
fn invoke_refuses_answers_for_a_script_button_before_running_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ops = bar_with_hook_args("Ops", quick_args());
    let ops_id = ops.id;
    let mut panel = panel_with(&dir, vec![ops]);
    let sink = Recorder::with_sessions(vec![active(None)]);
    let hooks = RecordingHooks::default();
    panel.set_hooks(Box::new(hooks.clone()));

    let result = panel.invoke(
        TabId::test(1),
        ops_id,
        0,
        Some(&answers(&[("Name", "x")], false)),
        &VaultAccess::none(),
        &sink,
    );

    assert_eq!(
        result.err(),
        Some(InvokeError::UnknownAnswer("Name".to_owned()))
    );
    assert!(hooks.0.borrow().is_empty());
}

#[test]
fn invoke_writes_up_to_a_delay_and_hands_back_the_rest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seq = bar("Seq", &[("Seq", send("a{delay:1s}b"))]);
    let seq_id = seq.id;
    let mut panel = panel_with(&dir, vec![seq]);
    let sink = Recorder::with_sessions(vec![active(None)]);

    let _rest = panel
        .invoke(TabId::test(1), seq_id, 0, None, &VaultAccess::none(), &sink)
        .expect("invoked");

    assert_eq!(sink.written(), b"a");
}

type Ran = std::rc::Rc<RefCell<Vec<(String, BTreeMap<String, String>)>>>;
/// What each press asked for: whether to ask for values and the tab it was pressed in.
type Presses = std::rc::Rc<RefCell<Vec<(bool, Option<HookTab>)>>>;

/// A script engine that records the hooks it is asked to run with their arguments.
#[derive(Clone, Default)]
struct RecordingHooks(Ran, Presses);

impl ScriptHooks for RecordingHooks {
    fn is_registered(&self, _hook: &ScriptHookId) -> bool {
        true
    }

    fn run(
        &self,
        hook: &ScriptHookId,
        args: &HookArgs,
        ask: bool,
        tab: Option<HookTab>,
    ) -> Result<(), transitus_core::button_bar::HookError> {
        self.1.borrow_mut().push((ask, tab));
        self.0.borrow_mut().push((hook.0.clone(), args.to_map()));
        Ok(())
    }
}

fn quick_args() -> HookArgs {
    HookArgs::new(vec![
        HookArg::parse("mode=quick").expect("arg"),
        HookArg::parse("target=a=b").expect("arg"),
    ])
    .expect("args")
}

fn expected_args() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("mode".to_owned(), "quick".to_owned()),
        ("target".to_owned(), "a=b".to_owned()),
    ])
}

/// A bar with one script button that carries `args`.
fn bar_with_hook_args(name: &str, args: HookArgs) -> ButtonBar {
    let hook = ButtonAction::RunScriptHook(ScriptHookId("backup.lua".into()));
    let mut ops = bar(name, &[("Backup", hook)]);
    ops.buttons[0].hook_args = args;
    ops
}

#[test]
fn invoke_runs_a_script_hook_with_its_arguments_and_reports_a_failing_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ops = bar_with_hook_args("Ops", quick_args());
    let ops_id = ops.id;
    let mut panel = panel_with(&dir, vec![ops]);
    let sink = Recorder::with_sessions(vec![active(None)]);
    let hooks = RecordingHooks::default();

    assert!(matches!(
        panel.invoke(TabId::test(1), ops_id, 0, None, &VaultAccess::none(), &sink),
        Err(InvokeError::Failed(reason)) if reason == "The script engine is not available"
    ));
    panel.set_hooks(Box::new(hooks.clone()));
    let _ = panel
        .invoke(TabId::test(1), ops_id, 0, None, &VaultAccess::none(), &sink)
        .expect("hook runs");

    assert_eq!(
        *hooks.0.borrow(),
        [("backup.lua".to_owned(), expected_args())]
    );
}

#[test]
fn pressing_a_script_button_hands_its_arguments_to_the_hook() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar_with_hook_args("Ops", quick_args())]);
    let sink = Recorder::default();
    let hooks = RecordingHooks::default();
    panel.set_hooks(Box::new(hooks.clone()));

    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(
        *hooks.0.borrow(),
        [("backup.lua".to_owned(), expected_args())]
    );
}

#[test]
fn pressing_a_script_button_hands_over_the_ask_flag_and_the_tab_the_bar_acts_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ops = bar_with_hook_args("Ops", quick_args());
    ops.buttons[0].hook_ask = true;
    let mut panel = panel_with(&dir, vec![ops]);
    let sink = Recorder::default();
    let hooks = RecordingHooks::default();
    panel.set_hooks(Box::new(hooks.clone()));

    let _ = panel.update(Message::Pressed(0), &sink);
    let mut shown = active(None);
    shown.tab = TabId::test(7);
    panel.set_active(Some(shown));
    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(
        *hooks.1.borrow(),
        [(true, None), (true, Some(HookTab(TabId::test(7).get())))]
    );
}

#[test]
fn invoke_hands_over_the_buttons_flag_and_the_invoked_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ops = bar_with_hook_args("Ops", quick_args());
    let ops_id = ops.id;
    let mut panel = panel_with(&dir, vec![ops]);
    let sink = Recorder::with_sessions(vec![active(None)]);
    let hooks = RecordingHooks::default();
    panel.set_hooks(Box::new(hooks.clone()));

    let _ = panel.update(Message::Pressed(0), &sink);
    let _ = panel
        .invoke(TabId::test(1), ops_id, 0, None, &VaultAccess::none(), &sink)
        .expect("hook runs");

    assert_eq!(
        *hooks.1.borrow(),
        [(false, None), (false, Some(HookTab(TabId::test(1).get())))]
    );
}

#[test]
fn a_script_button_without_arguments_runs_with_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, vec![bar_with_hook_args("Ops", HookArgs::default())]);
    let sink = Recorder::default();
    let hooks = RecordingHooks::default();
    panel.set_hooks(Box::new(hooks.clone()));

    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(
        *hooks.0.borrow(),
        [("backup.lua".to_owned(), BTreeMap::new())]
    );
}

/// The drawer as it is on screen: the header controls above the body.
fn header_and_body(panel: &ButtonBarPanel) -> Element<'_, crate::app::Message> {
    iced::widget::column![
        PanelHost::header_actions(panel).expect("header controls"),
        PanelHost::view(panel)
    ]
    .into()
}

/// The widget that holds keyboard focus after the panel's `focus_changed(true)` task ran
/// against its real view.
fn focused_after_focus_gained(panel: &mut ButtonBarPanel) -> Option<String> {
    use crate::panels::focus_probe::Probe;

    let gained = PanelHost::focus_changed(panel, true);
    let mut probe = Probe::new(header_and_body(panel));
    probe.apply(gained);
    probe.focused()
}

#[test]
fn focusing_the_panel_lands_on_the_bar_picker() {
    use crate::panels::focus_probe::named;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(
        &dir,
        vec![bar(
            "Ops",
            &[("Up", ButtonAction::RunScriptHook(ScriptHookId("up".into())))],
        )],
    );

    assert_eq!(
        focused_after_focus_gained(&mut panel),
        Some(named("button-bars-picker"))
    );
    let lost = PanelHost::focus_changed(&mut panel, false);
    assert_eq!(
        crate::panels::focus_probe::Probe::new(PanelHost::view(&panel)).apply(lost),
        0,
        "losing focus does not touch widgets"
    );
}

#[test]
fn the_window_losing_focus_unfocuses_the_bar_picker() {
    use crate::panels::focus_probe::{Probe, named};
    use crate::panels::{BlurCause, Message as PanelMessage, Panels, Slot};

    let dir = tempfile::tempdir().expect("tempdir");
    let panel = panel_with(
        &dir,
        vec![bar(
            "Ops",
            &[("Up", ButtonAction::RunScriptHook(ScriptHookId("up".into())))],
        )],
    );
    let id = PanelHost::id(&panel);
    let mut panels = Panels::<crate::app::Message>::default();
    panels.register(panel, Slot::Bottom).expect("register");
    let _ = panels.open_drawer(&id);
    let gained = panels.update(PanelMessage::FocusNext);
    let lost = panels.blur(BlurCause::WindowUnfocus, None);

    let panel = panels.host::<ButtonBarPanel>(&id).expect("the panel");
    let mut probe = Probe::new(header_and_body(panel));
    probe.apply(gained);
    assert_eq!(probe.focused(), Some(named("button-bars-picker")));
    probe.apply(lost);
    assert_eq!(probe.focused(), None);
}

#[test]
fn focusing_the_panel_without_bars_lands_on_import() {
    use crate::panels::focus_probe::named;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = panel_with(&dir, Vec::new());

    assert_eq!(
        focused_after_focus_gained(&mut panel),
        Some(named("button-bars-import"))
    );
}

/// The strip's controls with a `Lab` bar of a string button and a hook button, and a `Prod`
/// bar after it; the session is connected unless `connected` is false.
fn quick_panel(dir: &tempfile::TempDir, connected: bool) -> ButtonBarPanel {
    let hook = ButtonAction::RunScriptHook(ScriptHookId("up".into()));
    let mut panel = panel_with(
        dir,
        vec![
            bar("Lab", &[("Ping", send("ping")), ("Up", hook)]),
            bar("Prod", &[]),
        ],
    );
    panel.set_active(Some(ActiveSession {
        connected,
        ..active(None)
    }));
    panel
}

#[test]
fn the_strip_has_the_bar_selector_then_the_shown_bars_buttons() {
    use iced::keyboard::key::Named;

    let dir = tempfile::tempdir().expect("tempdir");
    let panel = quick_panel(&dir, true);
    let quick = || PanelHost::quick_actions(&panel).expect("quick actions");
    let mut probe = crate::panels::focus_probe::Probe::new(quick());
    assert_eq!(probe.focusable_count(), 3, "selector, Ping and Up");

    let taps: Vec<String> = crate::panels::focus_probe::Probe::new(quick())
        .activate_each(Named::Space)
        .into_iter()
        .skip(1)
        .flatten()
        .map(|message| format!("{message:?}"))
        .collect();
    assert_eq!(taps, ["ButtonBar(Pressed(0))", "ButtonBar(Pressed(1))"]);
}

#[test]
fn a_string_button_stays_disabled_in_the_strip_without_a_connected_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let panel = quick_panel(&dir, false);

    let mut probe =
        crate::panels::focus_probe::Probe::new(PanelHost::quick_actions(&panel).expect("some"));

    assert_eq!(probe.focusable_count(), 2, "selector and the hook button");
}

#[test]
fn choosing_a_bar_in_the_strip_changes_the_shown_bar_and_takes_no_picker_id() {
    use crate::panels::focus_probe::{Probe, named};
    use iced::keyboard::key::Named;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = quick_panel(&dir, true);
    let sink = Recorder::default();
    assert_eq!(panel.shown().map(|bar| bar.name.as_str()), Some("Lab"));

    let picked = {
        let mut strip = Probe::new(PanelHost::quick_actions(&panel).expect("some"));
        strip.apply(widget::operation::focus::<crate::app::Message>(PICKER_ID));
        strip.focused()
    };
    assert_eq!(picked, None, "the strip's selector has no PICKER_ID");
    let taps =
        Probe::new(PanelHost::quick_actions(&panel).expect("some")).activate_each(Named::ArrowDown);
    let Some(crate::app::Message::ButtonBar(chosen)) =
        taps.into_iter().next().and_then(|m| m.into_iter().next())
    else {
        panic!("the selector sends a bar choice");
    };
    let _ = panel.update(chosen, &sink);

    assert_eq!(panel.shown().map(|bar| bar.name.as_str()), Some("Prod"));
    let mut drawer = Probe::new(PanelHost::view(&panel));
    drawer.apply(widget::operation::focus::<crate::app::Message>(PICKER_ID));
    assert_eq!(drawer.focused(), Some(named("button-bars-picker")));
    let only_selector =
        Probe::new(PanelHost::quick_actions(&panel).expect("some")).focusable_count();
    assert_eq!(only_selector, 1, "an empty bar leaves only the selector");
}

const FAST_POLL: Duration = Duration::from_millis(20);

fn shown_panel(dir: &tempfile::TempDir, bars: &[ButtonBar]) -> ButtonBarPanel {
    let outside = outside_bars(dir);
    for bar in bars {
        outside.save(bar).expect("save bar");
    }
    let mut panel = ButtonBarPanel::default();
    panel.open_polling(dir.path(), dir.path(), VaultSlot::default(), FAST_POLL);
    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, true);
    panel
}

/// What another process opening the same directory would use.
fn outside_bars(dir: &tempfile::TempDir) -> TypedStore<ButtonBar> {
    TypedStore::open(dir.path(), MAX_BACKUPS).expect("outside bars")
}

fn outside_assignments(dir: &tempfile::TempDir) -> SingletonStore<BarAssignments> {
    SingletonStore::open(dir.path(), BarAssignments::FILE_NAME, MAX_BACKUPS)
        .expect("outside assignments")
}

/// Ticks until `done` holds. The watcher is a polling thread, so the wait is bounded by a
/// deadline rather than a fixed sleep.
fn tick_until(panel: &mut ButtonBarPanel, done: impl Fn(&ButtonBarPanel) -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let _ = panel.update(Message::Tick, &Recorder::default());
        if done(panel) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn names(panel: &ButtonBarPanel) -> Vec<&str> {
    panel.bars.iter().map(|bar| bar.name.as_str()).collect()
}

#[test]
fn a_bar_written_by_another_process_appears_without_moving_the_shown_bar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = shown_panel(&dir, &[bar("Lab", &[("Ping", send("ping"))])]);
    let _ = panel.update(Message::MakeDefault, &Recorder::default());
    let lab = panel.shown().map(|bar| bar.id);

    outside_bars(&dir)
        .save(&bar("Alpha", &[("Up", send("up"))]))
        .expect("outside save");

    assert!(tick_until(&mut panel, |p| names(p) == ["Alpha", "Lab"]));
    assert_eq!(panel.shown().map(|bar| bar.id), lab, "the shown bar stays");
}

#[test]
fn an_edited_bar_replaces_its_copy_and_leaves_an_open_prompt_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let net = bar("Net", &[("Vlan", send("{prompt:Id}"))]);
    let mut panel = shown_panel(&dir, std::slice::from_ref(&net));
    panel.set_active(Some(active(None)));
    let _ = panel.update(Message::Pressed(0), &Recorder::default());
    assert!(panel.pending.is_some());

    let mut edited = net.clone();
    edited.buttons[0].label = "Interface".into();
    outside_bars(&dir).save(&edited).expect("outside save");

    assert!(tick_until(&mut panel, |p| {
        p.bars
            .first()
            .is_some_and(|bar| bar.buttons[0].label == "Interface")
    }));
    assert_eq!(panel.bars.len(), 1, "replaced, not added");
    assert!(panel.pending.is_some(), "the prompt is still open");
}

#[test]
fn a_bar_deleted_by_another_process_goes_and_the_shown_one_falls_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let ops = bar("Ops", &[("Up", send("up"))]);
    let mut panel = shown_panel(&dir, &[lab.clone(), ops.clone()]);
    panel.assignments.default_bar = Some(lab.id);
    assert_eq!(panel.shown().map(|bar| bar.id), Some(lab.id));

    outside_bars(&dir).delete(lab.id).expect("outside delete");

    assert!(tick_until(&mut panel, |p| names(p) == ["Ops"]));
    assert_eq!(panel.shown().map(|bar| bar.id), Some(ops.id));
}

#[test]
fn assignments_written_by_another_process_are_read_on_a_tick() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let ops = bar("Ops", &[("Up", send("up"))]);
    let mut first = BarAssignments::new();
    first.default_bar = Some(lab.id);
    outside_assignments(&dir).save(&first).expect("first");
    let mut panel = shown_panel(&dir, &[lab.clone(), ops.clone()]);
    assert_eq!(panel.shown().map(|bar| bar.id), Some(lab.id));

    let session = SessionId::random();
    let mut second = BarAssignments::new();
    second.default_bar = Some(ops.id);
    second.set_override(session, lab.id);
    outside_assignments(&dir).save(&second).expect("second");
    let _ = panel.update(Message::Tick, &Recorder::default());

    assert_eq!(panel.shown().map(|bar| bar.id), Some(ops.id));
    panel.set_active(Some(active(Some(session))));
    assert_eq!(panel.shown().map(|bar| bar.id), Some(lab.id));
}

#[test]
fn the_panels_own_assignment_save_is_not_read_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
    let _ = panel.update(Message::MakeDefault, &Recorder::default());
    assert_eq!(panel.assignments.default_bar, Some(lab.id));

    // A reload would bring the saved default back over this in-memory change.
    panel.assignments.default_bar = None;
    let _ = panel.update(Message::Tick, &Recorder::default());

    assert_eq!(panel.assignments.default_bar, None);
}

#[test]
fn an_unreadable_bar_file_keeps_the_copy_in_memory_and_is_reported_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
    let outside = outside_bars(&dir);
    let mut renamed = lab.clone();
    renamed.name = "Lab v2".into();
    outside.save(&renamed).expect("outside save");
    assert!(tick_until(&mut panel, |p| names(p) == ["Lab v2"]));
    assert_eq!(panel.notice, None);

    // The first version is now the newest backup, which a plain load would fall back to.
    AtomicWriter::write(
        &outside.dir().join(format!("{}.toml", lab.id.0)),
        b"not = [valid",
    )
    .expect("corrupt");

    assert!(tick_until(&mut panel, |p| p.notice.is_some()));
    assert_eq!(names(&panel), ["Lab v2"]);
    assert_read_problem(panel.notice.as_deref());
    let _ = panel.update(Message::DismissNotice, &Recorder::default());
    for _ in 0..10 {
        std::thread::sleep(FAST_POLL);
        let _ = panel.update(Message::Tick, &Recorder::default());
    }
    assert_eq!(panel.notice, None, "reported once");
    assert_eq!(names(&panel), ["Lab v2"]);
}

#[test]
fn an_unreadable_assignments_file_keeps_the_assignments_in_memory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
    let _ = panel.update(Message::MakeDefault, &Recorder::default());

    std::fs::write(
        dir.path().join(BarAssignments::FILE_NAME),
        "not = [valid, at all",
    )
    .expect("corrupt");
    let _ = panel.update(Message::Tick, &Recorder::default());

    assert!(panel.notice.is_some());
    assert_eq!(panel.assignments.default_bar, Some(lab.id));
}

fn assert_read_problem(notice: Option<&str>) {
    let notice = notice.expect("a notice");
    assert!(notice.contains("could not be read"), "{notice}");
    assert!(!notice.contains("saved"), "{notice}");
}

#[test]
fn a_bar_store_that_cannot_open_says_it_could_not_be_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let blocker = dir.path().join("not-a-dir");
    std::fs::write(&blocker, b"").expect("blocker");
    let mut panel = ButtonBarPanel::default();

    panel.open_polling(dir.path(), &blocker, VaultSlot::default(), FAST_POLL);

    assert_read_problem(panel.notice.as_deref());
}

#[test]
fn an_unreadable_bar_file_at_open_is_counted_as_a_read_problem() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let outside = outside_bars(&dir);
    outside.save(&lab).expect("save bar");
    AtomicWriter::write(
        &outside.dir().join(format!("{}.toml", lab.id.0)),
        b"not = [valid",
    )
    .expect("corrupt");
    let mut panel = ButtonBarPanel::default();

    panel.open_polling(dir.path(), dir.path(), VaultSlot::default(), FAST_POLL);

    assert_read_problem(panel.notice.as_deref());
    assert!(
        panel
            .notice
            .as_deref()
            .is_some_and(|n| n.contains("1 file(s)"))
    );
}

#[test]
fn a_corrupt_then_valid_bar_file_leaves_no_stale_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
    let outside = outside_bars(&dir);
    AtomicWriter::write(
        &outside.dir().join(format!("{}.toml", lab.id.0)),
        b"not = [valid",
    )
    .expect("corrupt");
    assert!(tick_until(&mut panel, |p| p.notice.is_some()));
    assert_read_problem(panel.notice.as_deref());

    let mut renamed = lab.clone();
    renamed.name = "Lab v2".into();
    outside.save(&renamed).expect("valid again");

    assert!(tick_until(&mut panel, |p| {
        names(p) == ["Lab v2"] && p.notice.is_none()
    }));
}

#[test]
fn a_clean_poll_does_not_clear_a_notice_that_replaced_the_unreadable_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
    let outside = outside_bars(&dir);
    AtomicWriter::write(
        &outside.dir().join(format!("{}.toml", lab.id.0)),
        b"not = [valid",
    )
    .expect("corrupt");
    assert!(tick_until(&mut panel, |p| p.notice.is_some()));
    panel.notice = Some(strings::BUTTON_BARS_EXPORTED.to_owned());

    let mut renamed = lab.clone();
    renamed.name = "Lab v2".into();
    outside.save(&renamed).expect("valid again");

    assert!(tick_until(&mut panel, |p| names(p) == ["Lab v2"]));
    assert_eq!(panel.notice.as_deref(), Some(strings::BUTTON_BARS_EXPORTED));
}

#[test]
fn a_failed_save_keeps_the_saved_wording() {
    let panel = ButtonBarPanel::default();

    let error = panel
        .save_bar(&bar("Lab", &[]))
        .expect_err("no store is open");

    assert!(error.contains("could not be saved"), "{error}");
}

/// Creates a bar called `name` and makes it the default through the profile editors dialog,
/// as a user does after "Edit bars...", and closes the dialog.
fn create_default_bar_in_the_dialog(dir: &tempfile::TempDir, name: &str) {
    use crate::dialogs::profile_editors::shell::ShellMessage;
    use crate::dialogs::profile_editors::{self as editors, ProfileEditors, ProfileType};

    let mut dialog = ProfileEditors::default();
    dialog.set_data_dir(dir.path());
    let _ = dialog.update(editors::Message::Open(ProfileType::ButtonBar));
    for message in [
        ShellMessage::New,
        ShellMessage::Name(name.to_owned()),
        ShellMessage::Save,
        ShellMessage::ToggleDefault,
    ] {
        let _ = dialog.update(editors::Message::ButtonBar(message));
    }
    let _ = dialog.update(editors::Message::Close);
    assert!(!dialog.is_open(), "closed");
}

#[test]
fn a_bar_created_in_the_editor_shows_after_a_reload_and_is_not_read_back_as_external() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = shown_panel(&dir, &[]);
    assert!(panel.shown().is_none());

    create_default_bar_in_the_dialog(&dir, "Ops");
    let _ = panel.update(Message::Reload, &Recorder::default());

    assert_eq!(names(&panel), ["Ops"]);
    assert_eq!(panel.shown().map(|bar| bar.name.as_str()), Some("Ops"));
    assert_eq!(
        panel.assignments.default_bar,
        panel.shown().map(|bar| bar.id)
    );
    assert_eq!(panel.notice, None);

    // The assignments the dialog wrote were taken as read: a tick does not read them again
    // over this in-memory change, and the watcher finding the new bar file reports nothing.
    panel.assignments.default_bar = None;
    for _ in 0..10 {
        std::thread::sleep(FAST_POLL);
        let _ = panel.update(Message::Tick, &Recorder::default());
    }
    assert_eq!(panel.assignments.default_bar, None);
    assert_eq!(names(&panel), ["Ops"]);
    assert_eq!(panel.notice, None);
}

#[test]
fn the_buttons_edited_in_the_dialog_show_after_a_reload_without_an_external_edit_notice() {
    use std::sync::Arc;

    use iced::widget::text_editor::{Action, Edit as TextEdit};

    use crate::dialogs::profile_editors::button_bar::Edit;
    use crate::dialogs::profile_editors::shell::ShellMessage;
    use crate::dialogs::profile_editors::{self as editors, ProfileEditors, ProfileType};
    use crate::panels::send_text::EditAction;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = shown_panel(&dir, &[]);
    let mut dialog = ProfileEditors::default();
    dialog.set_data_dir(dir.path());
    let _ = dialog.update(editors::Message::Open(ProfileType::ButtonBar));
    for message in [
        ShellMessage::New,
        ShellMessage::Name("Ops".to_owned()),
        ShellMessage::Edit(Edit::AddButton),
        ShellMessage::Edit(Edit::Label(0, "Version".to_owned())),
        ShellMessage::Edit(Edit::TextAction(
            0,
            EditAction(Action::Edit(TextEdit::Paste(Arc::new(
                "show version\\r".to_owned(),
            )))),
        )),
        ShellMessage::Save,
        ShellMessage::ToggleDefault,
    ] {
        let _ = dialog.update(editors::Message::ButtonBar(message));
    }
    let _ = dialog.update(editors::Message::Close);

    let _ = panel.update(Message::Reload, &Recorder::default());
    for _ in 0..10 {
        std::thread::sleep(FAST_POLL);
        let _ = panel.update(Message::Tick, &Recorder::default());
    }

    let shown = panel.shown().expect("the bar is shown");
    assert_eq!(shown.buttons.len(), 1);
    assert_eq!(shown.buttons[0].label, "Version");
    assert_eq!(panel.notice, None, "its own save is not an external edit");
}

#[test]
fn a_reload_drops_the_bar_the_editor_deleted_and_the_default_it_cleared() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = bar("Lab", &[("Ping", send("ping"))]);
    let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
    let _ = panel.update(Message::MakeDefault, &Recorder::default());
    outside_bars(&dir).delete(lab.id).expect("delete");
    let mut cleared = BarAssignments::new();
    cleared.default_bar = None;
    outside_assignments(&dir).save(&cleared).expect("clear");

    let _ = panel.update(Message::Reload, &Recorder::default());

    assert!(panel.bars.is_empty());
    assert_eq!(panel.assignments.default_bar, None);
    assert!(panel.shown().is_none());
}

#[test]
fn only_a_shown_panel_with_open_stores_ticks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = ButtonBarPanel::default();
    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, true);
    assert_eq!(panel.subscription().units(), 0, "no stores");

    panel.open(dir.path(), dir.path(), VaultSlot::default());
    assert_eq!(panel.subscription().units(), 1, "shown");

    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, false);
    assert_eq!(panel.subscription().units(), 0, "hidden");
}

/// A focused tab of `focus`, connected or not.
fn focused(focus: FocusKind, connected: bool) -> ActiveSession {
    ActiveSession {
        focus,
        connected,
        ..active(None)
    }
}

fn script(name: &str) -> ButtonAction {
    ButtonAction::RunScriptHook(ScriptHookId(name.into()))
}

/// The needs of scripts that act on their tab (`bound.lua` may reach a local shell,
/// `typing.lua` may not), on any tab (`any.lua`) or on none (`free.lua`).
fn needs() -> Arc<TabNeeds> {
    use crate::automation::tab_needs::ScriptTabNeeds as Needs;
    Arc::new(TabNeeds::from_needs([
        ("bound.lua".to_owned(), Needs::Bound { local: true }),
        ("typing.lua".to_owned(), Needs::Bound { local: false }),
        ("any.lua".to_owned(), Needs::Any),
        ("free.lua".to_owned(), Needs::None),
    ]))
}

/// A panel whose bar has a string button and one button per script of [`needs`], plus
/// `unknown.lua`, whose needs are not known; `focus` is the focused tab.
fn gated_panel(dir: &tempfile::TempDir, focus: Option<ActiveSession>) -> ButtonBarPanel {
    let scripts = [
        "bound.lua",
        "typing.lua",
        "any.lua",
        "free.lua",
        "unknown.lua",
    ];
    let mut buttons = vec![("Ping", send("ping"))];
    buttons.extend(scripts.map(|name| (name, script(name))));
    let mut panel = panel_with(dir, vec![bar("Gated", &buttons)]);
    panel.set_tab_needs(needs());
    panel.set_active(focus);
    panel
}

/// The buttons of the shown bar that do not act now, with why, by label.
fn refused(panel: &ButtonBarPanel) -> Vec<(String, Reason)> {
    let gate = panel.gate();
    panel
        .shown()
        .expect("a bar")
        .buttons
        .iter()
        .filter_map(|button| Some((button.label.clone(), gate.check(&button.action).err()?)))
        .collect()
}

fn refusal(label: &str, reason: Reason) -> (String, Reason) {
    (label.to_owned(), reason)
}

/// The labels of the buttons that can be pressed, in the order the bar shows them.
fn enabled_labels(panel: &ButtonBarPanel) -> Vec<String> {
    let bar = panel.shown().expect("a bar");
    presses(iced::widget::row(panel.button_items(bar)).into())
        .iter()
        .map(|press| {
            let index: usize = press
                .trim_start_matches("Pressed(")
                .trim_end_matches(')')
                .parse()
                .expect("a button index");
            bar.buttons[index].label.clone()
        })
        .collect()
}

#[test]
fn a_connected_rdp_tab_takes_text_but_greys_out_tab_bound_scripts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, true)));

    assert_eq!(
        refused(&panel),
        [
            refusal("bound.lua", Reason::Rdp),
            refusal("typing.lua", Reason::Rdp),
        ]
    );
    assert_eq!(
        enabled_labels(&panel),
        ["Ping", "any.lua", "free.lua", "unknown.lua"],
        "text, and scripts that need no tab, any tab or have unknown needs stay enabled"
    );
}

#[test]
fn an_rdp_tab_that_is_not_connected_refuses_text_with_that_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, false)));

    assert_eq!(
        refused(&panel),
        [
            refusal("Ping", Reason::NotConnected),
            refusal("bound.lua", Reason::Rdp),
            refusal("typing.lua", Reason::Rdp),
        ]
    );
}

#[test]
fn a_file_manager_tab_greys_out_the_same_buttons_with_its_own_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let panel = gated_panel(&dir, Some(focused(FocusKind::Files, false)));

    assert_eq!(
        refused(&panel),
        [
            refusal("Ping", Reason::Files),
            refusal("bound.lua", Reason::Files),
            refusal("typing.lua", Reason::Files),
        ]
    );
}

#[test]
fn a_connected_terminal_or_vnc_tab_enables_every_button() {
    let dir = tempfile::tempdir().expect("tempdir");
    for focus in [FocusKind::Terminal, FocusKind::Vnc] {
        let panel = gated_panel(&dir, Some(focused(focus, true)));
        assert_eq!(refused(&panel), [], "{focus:?}");
        assert_eq!(enabled_labels(&panel).len(), 6, "{focus:?}");
    }
}

#[test]
fn a_local_shell_refuses_only_the_scripts_without_the_local_scope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let panel = gated_panel(&dir, Some(focused(FocusKind::LocalShell, true)));

    assert_eq!(refused(&panel), [refusal("typing.lua", Reason::LocalShell)]);
    assert_eq!(
        enabled_labels(&panel),
        ["Ping", "bound.lua", "any.lua", "free.lua", "unknown.lua"],
        "text and scripts with the scope reach a local shell"
    );
}

#[test]
fn a_tab_that_is_not_connected_refuses_text_and_bound_scripts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let panel = gated_panel(&dir, Some(focused(FocusKind::Terminal, false)));

    assert_eq!(
        refused(&panel),
        [
            refusal("Ping", Reason::NotConnected),
            refusal("bound.lua", Reason::NotConnected),
            refusal("typing.lua", Reason::NotConnected),
        ]
    );
}

#[test]
fn with_no_tab_open_text_and_bound_scripts_are_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let panel = gated_panel(&dir, None);

    assert_eq!(
        refused(&panel),
        [
            refusal("Ping", Reason::NoTab),
            refusal("bound.lua", Reason::NoTab),
            refusal("typing.lua", Reason::NoTab),
        ]
    );
}

#[test]
fn a_script_whose_needs_are_unknown_is_never_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, false)));
    panel.set_tab_needs(Arc::default());

    assert_eq!(refused(&panel), [refusal("Ping", Reason::NotConnected)]);
}

#[test]
fn a_click_on_a_refused_button_says_why_and_does_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, false)));
    let hooks = RecordingHooks::default();
    panel.set_hooks(Box::new(hooks.clone()));
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);
    assert_eq!(
        panel.notice.as_deref(),
        Some(strings::button_bars_refusal(Reason::NotConnected))
    );
    let _ = panel.update(Message::Pressed(1), &sink);
    assert_eq!(
        panel.notice.as_deref(),
        Some(strings::button_bars_refusal(Reason::Rdp))
    );

    assert!(sink.written().is_empty());
    assert!(hooks.0.borrow().is_empty(), "the script did not start");
    assert!(!panel.take_acted());
}

#[test]
fn a_script_button_runs_bound_to_the_focused_tab_even_when_it_is_a_remote_display() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, false)));
    let hooks = RecordingHooks::default();
    panel.set_hooks(Box::new(hooks.clone()));

    let _ = panel.update(Message::Pressed(4), &Recorder::default());

    assert_eq!(
        *hooks.1.borrow(),
        [(false, Some(HookTab(TabId::test(1).get())))],
        "the RDP tab the user looks at, not a hidden terminal"
    );
}

#[test]
fn invoke_refuses_what_the_tab_cannot_take_with_the_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let gated = bar(
        "Gated",
        &[("Ping", send("ping")), ("Bound", script("bound.lua"))],
    );
    let gated_id = gated.id;
    let mut panel = panel_with(&dir, vec![gated]);
    panel.set_tab_needs(needs());
    let hooks = RecordingHooks::default();
    panel.set_hooks(Box::new(hooks.clone()));
    let desktop = ActiveSession {
        tab: TabId::test(4),
        ..focused(FocusKind::Rdp, false)
    };
    let sink = Recorder::with_sessions(vec![active(None), desktop]);

    let mut invoke = |tab, index| {
        panel
            .invoke(tab, gated_id, index, None, &VaultAccess::none(), &sink)
            .err()
    };

    assert_eq!(
        invoke(TabId::test(4), 0),
        Some(InvokeError::Refused(Reason::NotConnected))
    );
    assert_eq!(
        invoke(TabId::test(4), 1),
        Some(InvokeError::Refused(Reason::Rdp))
    );
    assert_eq!(
        invoke(TabId::test(1), 1),
        None,
        "a connected terminal runs it"
    );
    assert!(sink.written().is_empty());
    assert_eq!(hooks.0.borrow().len(), 1);
}

#[test]
fn the_scripts_of_every_bar_are_listed_once_for_the_needs_lookup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let first = bar("A", &[("Go", send("go")), ("One", script("b.lua"))]);
    let second = bar("B", &[("Two", script("a.lua")), ("Again", script("b.lua"))]);
    let panel = panel_with(&dir, vec![first, second]);

    assert_eq!(panel.hook_names(), ["a.lua", "b.lua"]);
}

/// A panel whose "Send to" is a group of the saved session of `member` and of a file manager
/// tab called `desk`, with `member` open.
fn mixed_group_panel(dir: &tempfile::TempDir, member: &ActiveSession) -> ButtonBarPanel {
    let rdp_session = SessionId::random();
    let mut panel = group_panel(
        dir,
        vec![bar("Net", &[("Go", send("go"))])],
        std::slice::from_ref(member),
        &[member.session.expect("saved"), rdp_session],
    );
    panel.set_no_text(vec![NoTextTab {
        title: "desk".into(),
        session: rdp_session,
    }]);
    panel
}

#[test]
fn a_group_with_one_file_manager_and_one_ssh_member_enables_text_and_names_the_skipped_member() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ssh = member(2, "sw2", SessionId::random(), true);
    let mut panel = mixed_group_panel(&dir, &ssh);
    panel.set_active(Some(focused(FocusKind::Rdp, false)));
    let sink = Recorder::with_sessions(vec![ssh]);

    assert_eq!(
        refused(&panel),
        [],
        "the group has a member that takes text"
    );
    let _ = panel.update(Message::Pressed(0), &sink);

    assert_eq!(sink.written_to(TabId::test(2)), b"go");
    assert_eq!(
        panel.notice.as_deref(),
        Some("Sent to 1 session; takes no text: desk")
    );
}

#[test]
fn a_group_whose_open_tabs_take_no_text_greys_out_text_with_its_own_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ssh = member(2, "sw2", SessionId::random(), true);
    let mut panel = mixed_group_panel(&dir, &ssh);
    panel.set_open(OpenTabs::default());

    assert_eq!(refused(&panel), [refusal("Go", Reason::GroupTakesNoText)]);
    panel.set_no_text(Vec::new());
    assert_eq!(refused(&panel), [refusal("Go", Reason::GroupNotOpen)]);
}

/// A panel over `linked`'s vault with one button that sends `credential`'s password.
fn linked_panel(
    dir: &tempfile::TempDir,
    linked: &crate::session_lock::link_fixture::LinkedVault,
    credential: CredentialRef,
) -> ButtonBarPanel {
    let mut panel = ButtonBarPanel::default();
    panel.open(dir.path(), dir.path(), linked.slot());
    let bar = bar(
        "ops",
        &[("Pass", send(&format!("{{vault:{}}}\r", credential.0)))],
    );
    panel.save_bar(&bar).expect("save bar");
    panel.bars.push(bar);
    panel.sort_bars();
    panel.set_active(Some(active(None)));
    panel
}

#[tokio::test]
async fn a_linked_password_is_read_off_the_ui_thread_before_its_chunk_is_written() {
    use iced::futures::StreamExt as _;

    let linked = crate::session_lock::link_fixture::LinkedVault::new(None, PASSWORD);
    let elsewhere = linked.fetches_elsewhere();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = linked_panel(&dir, &linked, linked.link);
    let sink = Recorder::default();

    let reading = panel.update(Message::Pressed(0), &sink);

    assert_eq!(
        linked.fake.fetches(),
        0,
        "the click returned before the source was read"
    );
    assert!(
        sink.written().is_empty(),
        "nothing is written before the password"
    );
    let stream = iced_runtime::task::into_stream(reading).expect("a task");
    let fetched: Vec<Message> = stream
        .filter_map(|action| async move {
            match action {
                iced_runtime::Action::Output(message) => Some(message),
                _ => None,
            }
        })
        .collect()
        .await;
    assert_eq!(linked.fake.fetches(), 1);
    assert!(
        elsewhere.load(Ordering::SeqCst),
        "fetched off the calling thread"
    );
    assert!(matches!(fetched.as_slice(), [Message::Fetched(_)]));
    for message in fetched {
        let _ = panel.update(message, &sink);
    }
    assert_eq!(sink.written(), format!("{PASSWORD}\r").into_bytes());
    assert_eq!(linked.fake.fetches(), 1, "read once");
    assert_eq!(panel.notice, None);
}

#[test]
fn a_link_to_a_blocked_source_names_the_policy_and_writes_nothing() {
    let linked = crate::session_lock::link_fixture::LinkedVault::new(None, PASSWORD);
    let blocked = linked.blocked_link();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut panel = linked_panel(&dir, &linked, blocked);
    let sink = Recorder::default();

    let _ = panel.update(Message::Pressed(0), &sink);

    assert!(sink.written().is_empty());
    assert_eq!(
        panel.notice.as_deref(),
        Some(strings::CREDENTIAL_SOURCE_BLOCKED)
    );
    assert_eq!(linked.fake.fetches(), 0);
}

/// A rig whose vault is unlocked and whose every entry allows `allowed`.
fn unlocked_rig_allowing(allowed: &[&str]) -> LockedRig {
    let mut rig = LockedRig::new("echo {vault:ID}\r", true, true);
    rig.locked.store(false, Ordering::SeqCst);
    rig.panel.entry_scripts = FixedLists::of(allowed, &rig.locked);
    rig
}

fn invoke_as(rig: &mut LockedRig, script: Option<&str>) -> (Result<(), InvokeError>, Vec<u8>) {
    let bar = rig.panel.bars[0].id;
    let tab = active(None);
    let sink = Recorder::with_sessions(vec![tab.clone()]);
    let grant = VaultAccess::only([rig.credential])
        .for_script(script.map(|text| ScriptIdentity::parse(text).expect("identity")));

    let result = rig
        .panel
        .invoke(tab.tab, bar, 0, None, &grant, &sink)
        .map(|_| ());
    (result, sink.written())
}

#[test]
fn invoke_refuses_an_entry_whose_allowed_scripts_do_not_name_the_script() {
    for script in [Some("network/other.lua"), None] {
        let mut rig = unlocked_rig_allowing(&["network/sync.lua"]);

        let (result, written) = invoke_as(&mut rig, script);

        let Err(InvokeError::EntryScripts(err)) = result else {
            panic!("refused: {result:?}");
        };
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{script:?}");
        assert!(written.is_empty(), "nothing typed for {script:?}");
        assert_eq!(rig.asks(), 0);
    }
}

#[test]
fn invoke_types_an_entry_for_a_script_on_its_allowed_list_and_for_any_when_it_has_none() {
    let mut listed = unlocked_rig_allowing(&["a.lua", "network/sync.lua"]);
    let mut open = unlocked_rig_allowing(&[]);

    let (allowed, written) = invoke_as(&mut listed, Some("network/sync.lua"));
    let (unlisted_entry, open_written) = invoke_as(&mut open, None);

    assert_eq!(allowed, Ok(()));
    assert_eq!(written, format!("echo {PASSWORD}\r").into_bytes());
    assert_eq!(unlisted_entry, Ok(()));
    assert_eq!(open_written, format!("echo {PASSWORD}\r").into_bytes());
}

#[test]
fn invoke_fails_closed_when_the_allowed_scripts_of_an_entry_cannot_be_read() {
    let mut rig = unlocked_rig_allowing(&[]);
    rig.panel.entry_scripts = Box::new(FixedLists {
        allowed: Vec::new(),
        locked: Arc::clone(&rig.locked),
        broken: true,
    });
    let mut without_vault = unlocked_rig_allowing(&[]);
    without_vault.panel.entry_scripts = Box::new(VaultSlot::default());

    for rig in [&mut rig, &mut without_vault] {
        let (result, written) = invoke_as(rig, Some("a.lua"));

        assert!(
            matches!(result, Err(InvokeError::EntryScripts(_))),
            "{result:?}"
        );
        assert!(written.is_empty());
    }
}

#[test]
fn a_button_without_vault_tokens_ignores_the_allowed_scripts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ops = bar("Ops", &[("Run", send("uptime\r"))]);
    let ops_id = ops.id;
    let mut panel = panel_with(&dir, vec![ops]);
    panel.entry_scripts = Box::new(VaultSlot::default());
    let sink = Recorder::with_sessions(vec![active(None)]);
    let grant = VaultAccess::none().for_script(None);

    let result = panel.invoke(TabId::test(1), ops_id, 0, None, &grant, &sink);

    assert!(result.is_ok());
    assert_eq!(sink.written(), b"uptime\r".to_vec());
}
