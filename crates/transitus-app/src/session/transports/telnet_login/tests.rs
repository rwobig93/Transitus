use std::sync::Mutex as StdMutex;

use transitus_core::model::CredentialRef;

use super::*;
use crate::session::test_support::LockedLogin;
use crate::session_lock::VaultSlot;

/// A prompter that answers every question with `answer` and records the requests.
struct Answering {
    answer: fn() -> PromptResponse,
    asked: StdMutex<Vec<PromptRequest>>,
}

impl Answering {
    fn new(answer: fn() -> PromptResponse) -> Arc<Self> {
        Arc::new(Self {
            answer,
            asked: StdMutex::default(),
        })
    }

    fn asked(&self) -> Vec<PromptRequest> {
        self.asked.lock().expect("asked").clone()
    }
}

impl AuthPrompter for Answering {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        self.asked.lock().expect("asked").push(request.clone());
        let answer = (self.answer)();
        Box::pin(async move { answer })
    }
}

fn confirm() -> PromptResponse {
    PromptResponse::Answers(Vec::new())
}

fn decline() -> PromptResponse {
    PromptResponse::Cancelled
}

fn typed() -> EnteredCredential {
    EnteredCredential::Password {
        username: " alice ".into(),
        password: Zeroizing::new("s3cret".into()),
    }
}

fn source(
    chosen: EnteredCredential,
    vault: VaultSlot,
    prompter: Arc<Answering>,
    cleartext: bool,
) -> ChosenLogin {
    ChosenLogin {
        chosen,
        host: "router.lan".into(),
        auth: AuthFactory {
            sources: AuthSources::prompts_only(),
            vault,
            unlock: None,
            counters: Arc::new(transitus_ssh::fido::MemoryCounterStore::new()),
            pkcs11_module: Shared::default(),
        },
        prompter,
        cleartext,
        confirmed: AtomicBool::new(false),
    }
}

fn unlocked(username: Option<&str>) -> (LockedLogin, VaultSlot) {
    let login = LockedLogin::new(username, "vault-pass");
    login.answer_at(true, std::time::Instant::now());
    let slot = VaultSlot::filled(login.vault());
    (login, slot)
}

fn login_of(result: Result<TelnetLogin, String>) -> (Option<String>, String) {
    let login = result.expect("a login");
    (login.username.clone(), login.password.to_string())
}

#[tokio::test]
async fn a_typed_credential_asks_to_confirm_the_cleartext_and_goes_after_a_yes() {
    let prompter = Answering::new(confirm);
    let source = source(typed(), VaultSlot::default(), prompter.clone(), false);

    let (user, password) = login_of(source.login().await);

    assert_eq!(
        (user.as_deref(), password.as_str()),
        (Some("alice"), "s3cret")
    );
    let asked = prompter.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].name, strings::TELNET_CLEARTEXT_TITLE);
    assert_eq!(asked[0].instructions, strings::TELNET_CLEARTEXT_CONFIRM);
    assert!(asked[0].fields.is_empty(), "a question, nothing to type");
    assert!(
        !format!("{asked:?}").contains("s3cret"),
        "the question names no secret"
    );
}

#[tokio::test]
async fn a_no_sends_nothing_and_fails_the_connect_with_its_reason() {
    let prompter = Answering::new(decline);
    let source = source(typed(), VaultSlot::default(), prompter.clone(), false);

    assert_eq!(
        source.login().await.err().as_deref(),
        Some(strings::TELNET_SIGN_IN_DECLINED)
    );
    assert_eq!(prompter.asked().len(), 1);
}

#[tokio::test]
async fn the_answer_holds_for_the_attempts_of_one_connect_only() {
    let prompter = Answering::new(confirm);
    let first = source(typed(), VaultSlot::default(), prompter.clone(), false);
    first.login().await.expect("login");
    first.login().await.expect("login");
    assert_eq!(prompter.asked().len(), 1, "asked once for the connect");

    let next = source(typed(), VaultSlot::default(), prompter.clone(), false);
    next.login().await.expect("login");
    assert_eq!(prompter.asked().len(), 2, "a new connect asks again");
}

#[tokio::test]
async fn a_profile_that_allows_cleartext_is_not_asked() {
    let prompter = Answering::new(decline);
    let source = source(typed(), VaultSlot::default(), prompter.clone(), true);

    login_of(source.login().await);

    assert!(prompter.asked().is_empty());
}

#[tokio::test]
async fn a_saved_password_signs_in_with_its_user_name() {
    let (login, slot) = unlocked(Some("bob"));
    let prompter = Answering::new(confirm);
    let source = source(EnteredCredential::Saved(login.id), slot, prompter, true);

    let (user, password) = login_of(source.login().await);

    assert_eq!(
        (user.as_deref(), password.as_str()),
        (Some("bob"), "vault-pass")
    );
}

#[tokio::test]
async fn a_saved_credential_without_a_user_name_answers_only_the_password() {
    let (login, slot) = unlocked(None);
    let source = source(
        EnteredCredential::Saved(login.id),
        slot,
        Answering::new(confirm),
        true,
    );

    let (user, _) = login_of(source.login().await);

    assert_eq!(user, None);
}

#[tokio::test]
async fn a_key_is_refused_without_asking_and_a_saved_key_is_not_a_password() {
    let prompter = Answering::new(confirm);
    let key_file = EnteredCredential::KeyFile {
        username: "alice".into(),
        path: "/keys/id".into(),
        passphrase: Zeroizing::new(String::new()),
    };
    let refused = source(key_file, VaultSlot::default(), prompter.clone(), false);
    assert_eq!(
        refused.login().await.err().as_deref(),
        Some(strings::TELNET_CREDENTIAL_NOT_PASSWORD)
    );
    assert!(
        prompter.asked().is_empty(),
        "nothing to send, nothing to ask"
    );

    let (login, slot) = unlocked(Some("bob"));
    let key =
        transitus_vault::VaultEntry::new(transitus_vault::EntryKind::KeyFileRef("/keys/id".into()));
    login
        .vault()
        .lock()
        .expect("vault")
        .put_entry(&key)
        .expect("credential");
    let saved = source(
        EnteredCredential::Saved(key.id),
        slot,
        prompter.clone(),
        false,
    );
    assert_eq!(
        saved.login().await.err().as_deref(),
        Some(strings::TELNET_CREDENTIAL_NOT_PASSWORD)
    );
    assert!(prompter.asked().is_empty(), "a saved key asks nothing too");
}

#[tokio::test]
async fn a_saved_password_still_asks_before_it_is_sent() {
    let (login, slot) = unlocked(Some("bob"));
    let prompter = Answering::new(decline);
    let source = source(
        EnteredCredential::Saved(login.id),
        slot,
        prompter.clone(),
        false,
    );

    assert_eq!(
        source.login().await.err().as_deref(),
        Some(strings::TELNET_SIGN_IN_DECLINED)
    );
    assert_eq!(prompter.asked().len(), 1);
}

#[tokio::test]
async fn a_locked_or_missing_saved_credential_fails_the_connect_instead_of_sending_nothing() {
    let (login, slot) = unlocked(Some("bob"));
    login.lock();
    let locked = source(
        EnteredCredential::Saved(login.id),
        slot,
        Answering::new(confirm),
        true,
    );
    assert_eq!(
        locked.login().await.err().as_deref(),
        Some(strings::TELNET_CREDENTIAL_UNREADABLE)
    );

    let none = source(
        EnteredCredential::Saved(CredentialRef::random()),
        VaultSlot::default(),
        Answering::new(confirm),
        true,
    );
    assert_eq!(
        none.login().await.err().as_deref(),
        Some(strings::TELNET_CREDENTIAL_UNREADABLE)
    );
}
