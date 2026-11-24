//! Runs from the Scripts panel with declared parameters: the form, what it hands the script,
//! and the tab a run is bound to, with this test playing the UI thread.

use super::*;
use crate::automation::prompt::{Edit, ManualClock};
use crate::file_browser::tests::outputs;
use transitus_core::model::ScriptIdentity;
use transitus_script::host::{Manifest, ManifestDigest, ScriptConsents};

const RUN_TIMEOUT: Duration = Duration::from_secs(20);

pub(super) const FOLDER: &str =
    "[[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n";
const MODE: &str = "[[parameter]]\nname = \"mode\"\ntype = \"choice\"\n\
    choices = [\"fast\", \"safe\"]\ndefault = \"safe\"\n";
const PASSWORD: &str = "[[parameter]]\nname = \"password\"\ntype = \"secret\"\nrequired = true\n";

/// A Lua script with `parameters` (TOML) declared and `body` after them.
pub(super) fn lua(header: &str, parameters: &str, body: &str) -> String {
    let comment =
        |text: &str| -> String { text.lines().map(|line| format!("-- {line}\n")).collect() };
    format!(
        "{}-- transitus:parameters\n{}{body}\n",
        comment(header),
        comment(parameters)
    )
}

pub(super) fn no_tab() -> Harness {
    Harness::new(OneTransport(Mutex::new(VecDeque::new())))
}

/// The scripts panel and the automation over a harness.
pub(super) struct Rig {
    pub(super) h: Harness,
    pub(super) automation: Automation,
    pub(super) panels: Panels<crate::app::Message>,
    rdp: RdpSessions,
    pub(super) rx: mpsc::UnboundedReceiver<Event>,
    clock: Arc<ManualClock>,
    /// Whether the last update reported a run attempted from the panel.
    pub(super) attempted: bool,
    /// The runs whose result window an update asked to open, in order.
    pub(super) opened: Vec<RunId>,
    /// The triggered runs whose failure an update reported, in order.
    pub(super) triggered_failures: Vec<TriggeredFailure>,
}

impl Rig {
    pub(super) fn new(h: Harness) -> Self {
        Self::with_vault(h, VaultSlot::default(), |_| {})
    }

    /// A rig whose host reads `vault`, with `before_open` applied to the automation before it
    /// opens.
    pub(super) fn with_vault(
        h: Harness,
        vault: VaultSlot,
        before_open: impl FnOnce(&mut Automation),
    ) -> Self {
        let mut automation = Automation::default();
        before_open(&mut automation);
        let mut panels = Panels::<crate::app::Message>::default();
        panels
            .register(ScriptsPanel::default(), crate::panels::Slot::Bottom)
            .expect("register");
        panels
            .register(ButtonBarPanel::default(), crate::panels::Slot::Bottom)
            .expect("register");
        // The test plays the UI thread: it reads the events the host and the runs send.
        let rx = automation.events_rx.take().expect("events");
        let _ = automation.open(
            h.dir.path(),
            h.dir.path(),
            &h.dir.path().join(ScriptLibrary::DIR_NAME),
            LockedFields::default(),
            PolicyBaseline::default(),
            vault,
            &mut panels,
        );
        let clock = ManualClock::new();
        automation.prompts = prompt::ScriptPrompts::with_clock(clock.clone());
        Self {
            h,
            automation,
            panels,
            rdp: RdpSessions::default(),
            rx,
            clock,
            attempted: false,
            opened: Vec::new(),
            triggered_failures: Vec::new(),
        }
    }

    pub(super) fn write(&self, name: &str, source: &str) {
        let library = self.automation.library.as_ref().expect("library");
        std::fs::write(library.root().join(name), source).expect("script");
    }

    /// Records the user's consent to the manifest the library script `name` holds now, as a
    /// Yes in the consent dialog does.
    pub(super) fn allow(&self, name: &str) {
        let library = self.automation.library.as_ref().expect("library");
        let source = std::fs::read_to_string(library.root().join(name)).expect("script");
        let manifest = Manifest::parse(&source, "--").expect("manifest");
        ScriptConsents::in_config_dir(self.h.dir.path())
            .allow(
                &ScriptIdentity::parse(name).expect("identity"),
                &ManifestDigest::of(&manifest),
            )
            .expect("consent");
    }

    pub(super) fn update(&mut self, message: Message) -> Task<Message> {
        let outcome = self.automation.update(
            message,
            &mut self.h.sessions,
            &mut self.rdp,
            &mut self.h.windows,
            &mut self.panels,
        );
        self.attempted = outcome.attempted_from_panel;
        self.opened.extend(outcome.open_run);
        self.triggered_failures.extend(outcome.triggered_failure);
        outcome.task
    }

    pub(super) fn run(&mut self, name: &str) -> Task<Message> {
        self.update(Message::Panel(panel::Message::Run(name.to_owned())))
    }

    fn run_with_form(&mut self, name: &str) -> Task<Message> {
        self.update(Message::Panel(panel::Message::RunAsk(name.to_owned())))
    }

    pub(super) fn panel(&mut self) -> &mut ScriptsPanel {
        self.panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .expect("scripts panel")
    }

    pub(super) fn notice(&mut self) -> Option<String> {
        self.panel().notice().map(str::to_owned)
    }

    /// The notice of the button bar, where a press that does not start is answered.
    pub(super) fn bar_notice(&mut self) -> Option<String> {
        self.panels
            .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
            .expect("button bar panel")
            .notice()
            .map(str::to_owned)
    }

    /// Answers the dialog on screen once it has been there long enough.
    pub(super) fn answer(&mut self, messages: impl IntoIterator<Item = prompt::Message>) {
        self.clock.advance(prompt::ARMING_DELAY);
        for message in messages {
            let _ = self.update(Message::Prompt(message));
        }
    }

    /// Delivers what the form's task yields once its dialog is answered; the messages are
    /// returned as they were delivered.
    pub(super) fn deliver(&mut self, task: Task<Message>) -> Vec<Message> {
        let messages = outputs(task);
        for message in messages.clone() {
            let _ = self.update(message);
        }
        messages
    }

    /// Waits for the run that started and returns whether it succeeded, with its lines.
    pub(super) async fn finished(&mut self) -> (bool, Vec<String>) {
        let mut lines = Vec::new();
        loop {
            match tokio::time::timeout(RUN_TIMEOUT, self.rx.recv())
                .await
                .expect("the run reports")
                .expect("open")
            {
                event @ Event::Run(_, RunEvent::Line(..)) => {
                    if let Event::Run(_, RunEvent::Line(_, line)) = &event {
                        lines.push(line.clone());
                    }
                    // The panel keeps the log, which a failed run is explained from.
                    let _ = self.update(Message::Event(event));
                }
                // The UI thread sees the end, which lets go of what the run held.
                event @ Event::Run(_, RunEvent::Finished { succeeded }) => {
                    let _ = self.update(Message::Event(event));
                    return (succeeded, lines);
                }
                // The UI thread answers what the script asks the app.
                event @ Event::Host(_) => {
                    let _ = self.update(Message::Event(event));
                }
                _ => {}
            }
        }
    }

    pub(super) fn nothing_started(&mut self) -> bool {
        self.panel().run_count() == 0 && self.rx.try_recv().is_err()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_required_value_opens_the_form_and_the_answer_reaches_the_script() {
    let mut rig = Rig::new(no_tab());
    rig.write("find.lua", &lua("", FOLDER, "print(transitus.args.folder)"));

    let task = rig.run("find.lua");

    assert!(rig.automation.has_prompt(), "the form is open");
    assert_eq!(
        rig.automation.prompts.front_banner().as_deref(),
        Some("Script find.lua asks")
    );
    assert!(
        rig.nothing_started(),
        "nothing runs before the form is answered"
    );
    rig.answer([
        prompt::Message::Edit(0, Edit::Text("Lab".into())),
        prompt::Message::Submit,
    ]);
    rig.deliver(task);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["Lab"]);
    assert!(!rig.automation.has_prompt());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_the_form_starts_nothing() {
    let mut rig = Rig::new(no_tab());
    rig.write("find.lua", &lua("", FOLDER, "print(transitus.args.folder)"));

    let task = rig.run("find.lua");
    rig.answer([prompt::Message::Cancel]);
    rig.deliver(task);

    assert!(!rig.automation.has_prompt());
    assert!(rig.nothing_started(), "no run row and no run");
    assert_eq!(rig.notice(), None, "cancelling is not an error");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_with_a_form_asks_even_when_every_value_has_a_default() {
    let mut rig = Rig::new(no_tab());
    rig.write("mode.lua", &lua("", MODE, "print(transitus.args.mode)"));

    let plain = rig.run("mode.lua");
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded && plain.units() == 0, "Run starts at once");
    assert_eq!(lines, ["safe"]);
    assert!(!rig.automation.has_prompt());

    let task = rig.run_with_form("mode.lua");
    assert!(rig.automation.has_prompt(), "Run... opens the form");
    assert_eq!(rig.panel().run_count(), 1, "no second run yet");
    rig.answer([
        prompt::Message::Edit(0, Edit::Pick("fast".into())),
        prompt::Message::Submit,
    ]);
    rig.deliver(task);
    let (_, lines) = rig.finished().await;
    assert_eq!(lines, ["fast"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ask_never_refuses_a_missing_value_and_ask_always_opens_the_form() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "never.lua",
        &lua("", &format!("ask = \"never\"\n{FOLDER}"), "print('x')"),
    );
    rig.write(
        "always.lua",
        &lua(
            "",
            &format!("ask = \"always\"\n{MODE}"),
            "print(transitus.args.mode)",
        ),
    );

    let never = rig.run("never.lua");
    assert_eq!(never.units(), 0);
    assert!(!rig.automation.has_prompt());
    assert!(rig.nothing_started());
    let notice = rig.notice().expect("a notice");
    assert!(
        notice.contains("never.lua") && notice.contains("`folder`"),
        "{notice}"
    );

    let always = rig.run("always.lua");
    assert!(
        rig.automation.has_prompt(),
        "ask = always opens the form on Run"
    );
    rig.answer([prompt::Message::Cancel]);
    rig.deliver(always);
    assert!(rig.nothing_started());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_parameter_reaches_the_script_as_a_handle_only() {
    const SECRET: &str = "hunter2-38-16";
    let mut rig = Rig::new(no_tab());
    rig.write(
        "login.lua",
        &lua("", PASSWORD, "print(transitus.args.password)"),
    );

    let task = rig.run("login.lua");
    rig.answer([
        prompt::Message::Edit(0, Edit::Secret(SECRET.into())),
        prompt::Message::Submit,
    ]);
    let delivered = rig.deliver(task);

    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].starts_with("sec_") && !lines[0].contains(SECRET),
        "{lines:?}"
    );
    assert!(
        !format!("{delivered:?}").contains(SECRET),
        "no message carries the secret"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_started_from_the_form_is_bound_to_the_tab_active_at_the_press() {
    let (h, tab, _transport) = connected().await;
    let mut rig = Rig::new(h);
    rig.write(
        "other.lua",
        &lua(
            "transitus:capabilities\napi = [\"tabs:read\"]\n",
            FOLDER,
            &format!("transitus.tabs.read_screen{{ tab = {} }}", tab.get() + 1000),
        ),
    );

    let task = rig.run("other.lua");
    rig.answer([
        prompt::Message::Edit(0, Edit::Text("x".into())),
        prompt::Message::Submit,
    ]);
    rig.deliver(task);
    let (succeeded, lines) = rig.finished().await;

    assert!(!succeeded, "{lines:?}");
    let error = lines.last().expect("an error line");
    assert!(
        error.contains(&format!("bound to tab {}", tab.get())),
        "{error}"
    );
    assert_eq!(rig.notice(), None, "a tab is open, so no hint");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_no_tab_open_the_run_starts_unbound_and_the_hint_shows_once() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "any.lua",
        "-- transitus:capabilities\n-- api = [\"tabs:read\"]\ntransitus.tabs.read_screen{ tab = 1 }\n",
    );

    let _ = rig.run("any.lua");
    let (succeeded, lines) = rig.finished().await;

    assert!(!succeeded, "{lines:?}");
    let error = lines.last().expect("an error line");
    assert!(error.contains("not bound to one"), "{error}");
    assert_eq!(rig.notice().as_deref(), Some(strings::SCRIPTS_NO_TAB_HINT));
    let _ = rig.update(Message::Panel(panel::Message::DismissNotice));
    let _ = rig.run("any.lua");
    let _ = rig.finished().await;
    assert_eq!(rig.notice(), None, "the hint is shown once");
}

fn hook_args(pairs: &[&str]) -> HookArgs {
    HookArgs::new(
        pairs
            .iter()
            .map(|pair| HookArg::parse(pair).expect("arg"))
            .collect(),
    )
    .expect("args")
}

/// A button press as the bar reports it: `ask` is the button's flag, `tab` the pressing tab.
pub(super) fn pressed(name: &str, args: &[&str], ask: bool, tab: Option<TabId>) -> Message {
    Message::Event(Event::Hook(
        name.to_owned(),
        hook_args(args),
        ask,
        tab.map(|tab| HookTab(tab.get())),
    ))
}

pub(super) const HOOKED: &str = "print(transitus.args.folder, transitus.args.mode)";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_button_hook_gets_its_values_checked_but_never_a_form() {
    let mut rig = Rig::new(no_tab());
    rig.write("hooked.lua", &lua("", &format!("{FOLDER}{MODE}"), HOOKED));

    let missing = rig.update(pressed("hooked.lua", &[], false, None));
    assert_eq!(missing.units(), 0);
    assert!(!rig.automation.has_prompt(), "a hook does not ask");
    let notice = rig.bar_notice().expect("a notice in the bar");
    assert!(notice.contains("`folder`"), "{notice}");
    assert_eq!(rig.notice(), None, "the Scripts panel stays quiet");
    assert!(rig.nothing_started());

    let _ = rig.update(pressed("hooked.lua", &["folder=/srv"], false, None));
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["/srv\tsafe"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_vault_read_is_noticed_where_the_run_was_pressed() {
    use crate::automation::parameters::{Asking, Launch};

    let failed = |launch: Launch| {
        Message::VaultRead(Box::new(VaultRead {
            launch,
            read: Err("the vault is locked".to_owned()),
        }))
    };
    let mut rig = Rig::new(no_tab());

    let _ = rig.update(failed(Launch::new(
        "hooked.lua".to_owned(),
        Asking::Never,
        None,
    )));
    let notice = rig.bar_notice().expect("a notice in the bar");
    assert!(notice.contains("the vault is locked"), "{notice}");
    assert_eq!(rig.notice(), None, "the Scripts panel stays quiet");

    let _ = rig.update(failed(
        Launch::new("hooked.lua".to_owned(), Asking::ByScript, None).in_panel(),
    ));
    let shown = rig.notice().expect("a notice in the panel");
    assert!(shown.contains("the vault is locked"), "{shown}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ask_button_opens_the_form_with_its_arguments_filled_in_and_the_answer_runs_the_script()
{
    let mut rig = Rig::new(no_tab());
    rig.write("hooked.lua", &lua("", &format!("{FOLDER}{MODE}"), HOOKED));

    let task = rig.update(pressed("hooked.lua", &["folder=/srv"], true, None));

    assert!(rig.automation.has_prompt(), "pressing opens the form");
    assert!(rig.nothing_started(), "nothing runs before it is answered");
    // The folder field is left as it came, so the run only has /srv if the form held it.
    rig.answer([
        prompt::Message::Edit(1, Edit::Pick("fast".into())),
        prompt::Message::Submit,
    ]);
    rig.deliver(task);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["/srv\tfast"]);
    assert_eq!(rig.bar_notice(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_the_form_of_an_ask_button_runs_nothing() {
    let mut rig = Rig::new(no_tab());
    rig.write("hooked.lua", &lua("", &format!("{FOLDER}{MODE}"), HOOKED));

    let task = rig.update(pressed("hooked.lua", &["folder=/srv"], true, None));
    rig.answer([prompt::Message::Cancel]);
    rig.deliver(task);

    assert!(!rig.automation.has_prompt());
    assert!(rig.nothing_started());
    assert_eq!(rig.bar_notice(), None, "cancelling is not an error");
    assert_eq!(rig.notice(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ask_button_with_an_argument_that_breaks_a_declared_type_starts_nothing() {
    let mut rig = Rig::new(no_tab());
    rig.write("hooked.lua", &lua("", &format!("{FOLDER}{MODE}"), HOOKED));

    let _ = rig.update(pressed("hooked.lua", &["mode=slow"], true, None));

    assert!(!rig.automation.has_prompt(), "no form for a wrong value");
    let notice = rig.bar_notice().expect("a notice in the bar");
    assert!(
        notice.contains("hooked.lua") && notice.contains("`mode`"),
        "{notice}"
    );
    assert!(rig.nothing_started());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ask_button_for_a_script_without_parameters_says_so_and_starts_nothing() {
    let mut rig = Rig::new(no_tab());
    rig.write("plain.lua", "print('x')\n");

    let _ = rig.update(pressed("plain.lua", &["x=1"], true, None));

    assert!(!rig.automation.has_prompt());
    let notice = rig.bar_notice().expect("a notice in the bar");
    assert!(notice.contains("no parameters"), "{notice}");
    assert!(rig.nothing_started());
}

/// Two session tabs; the second one opened is the active one.
async fn two_tabs() -> (Harness, TabId, TabId) {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::from([
        RecordingTransport::new(),
        RecordingTransport::new(),
    ]))));
    let open = |h: &mut Harness, host: &str| {
        let spec = ConnectSpec::quick(
            &QuickConnect {
                protocol: QuickProtocol::Telnet,
                username: None,
                host: host.into(),
                port: 23,
                port_typed: true,
            },
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .expect("spec");
        let _ = h
            .sessions
            .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
    };
    open(&mut h, "core-sw1");
    let first = h.sessions.tabs().next().expect("first tab");
    h.pump_until(|h| h.sessions.is_connected(first)).await;
    open(&mut h, "core-sw2");
    let second = h
        .sessions
        .tabs()
        .find(|tab| *tab != first)
        .expect("second tab");
    h.pump_until(|h| h.sessions.is_connected(second)).await;
    (h, first, second)
}

/// A script that reads the screen of tab `target`.
fn reads_screen_of(target: TabId) -> String {
    lua(
        "transitus:capabilities\napi = [\"tabs:read\"]\n",
        FOLDER,
        &format!(
            "transitus.tabs.read_screen{{ tab = {} }}\nprint('read')",
            target.get()
        ),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_button_run_is_bound_to_the_tab_it_was_pressed_in_not_the_active_one() {
    let (h, pressing, active) = two_tabs().await;
    assert_eq!(
        invoking_tab(&h.windows),
        Some(api::TabId(active.get())),
        "the other tab is the active one"
    );
    let mut rig = Rig::new(h);
    rig.write("mine.lua", &reads_screen_of(pressing));
    rig.write("theirs.lua", &reads_screen_of(active));

    let _ = rig.update(pressed("mine.lua", &["folder=/srv"], false, Some(pressing)));
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "the pressing tab can be read: {lines:?}");
    assert_eq!(lines, ["read"]);

    let _ = rig.update(pressed(
        "theirs.lua",
        &["folder=/srv"],
        false,
        Some(pressing),
    ));
    let (succeeded, lines) = rig.finished().await;
    assert!(!succeeded, "{lines:?}");
    let error = lines.last().expect("an error line");
    assert!(
        error.contains(&format!("bound to tab {}", pressing.get())),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_form_of_an_ask_button_keeps_the_pressing_tab_for_the_run() {
    let (h, pressing, active) = two_tabs().await;
    let mut rig = Rig::new(h);
    rig.write("theirs.lua", &reads_screen_of(active));

    let task = rig.update(pressed("theirs.lua", &[], true, Some(pressing)));
    rig.answer([
        prompt::Message::Edit(0, Edit::Text("x".into())),
        prompt::Message::Submit,
    ]);
    rig.deliver(task);
    let (succeeded, lines) = rig.finished().await;

    assert!(!succeeded, "{lines:?}");
    let error = lines.last().expect("an error line");
    assert!(
        error.contains(&format!("bound to tab {}", pressing.get())),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_parameter_block_is_reported_and_starts_nothing() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "broken.lua",
        &lua(
            "",
            "[[parameter]]\nname = \"a\"\ntype = \"date\"\n",
            "print('x')",
        ),
    );

    let _ = rig.run("broken.lua");

    let notice = rig.notice().expect("a notice");
    assert!(
        notice.contains("broken.lua") && notice.contains("date"),
        "{notice}"
    );
    assert!(rig.nothing_started());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_without_parameters_pressed_in_the_panel_counts_as_attempted() {
    let mut rig = Rig::new(no_tab());
    rig.write("plain.lua", "print('x')\n");

    let _ = rig.run("plain.lua");

    assert!(rig.attempted);
    let _ = rig.finished().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_form_counts_as_attempted_only_once_it_is_confirmed() {
    let mut rig = Rig::new(no_tab());
    rig.write("find.lua", &lua("", FOLDER, "print(transitus.args.folder)"));

    let task = rig.run("find.lua");
    assert!(!rig.attempted, "the form is still asking");
    rig.answer([
        prompt::Message::Edit(0, Edit::Text("Lab".into())),
        prompt::Message::Submit,
    ]);
    assert!(!rig.attempted, "typing is not an attempt");
    rig.deliver(task);

    assert!(rig.attempted, "the confirmed form starts the run");
    let _ = rig.finished().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_run_with_a_form_counts_as_attempted() {
    let mut rig = Rig::new(no_tab());
    rig.write("mode.lua", &lua("", MODE, "print(transitus.args.mode)"));

    let task = rig.run_with_form("mode.lua");
    assert!(!rig.attempted);
    rig.answer([prompt::Message::Submit]);
    rig.deliver(task);

    assert!(rig.attempted);
    let _ = rig.finished().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_form_is_not_an_attempt() {
    let mut rig = Rig::new(no_tab());
    rig.write("find.lua", &lua("", FOLDER, "print(transitus.args.folder)"));

    let task = rig.run("find.lua");
    rig.answer([prompt::Message::Cancel]);
    rig.deliver(task);

    assert!(!rig.attempted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_run_counts_as_attempted_and_leaves_its_notice() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "never.lua",
        &lua("", &format!("ask = \"never\"\n{FOLDER}"), "print('x')"),
    );

    let _ = rig.run("never.lua");

    assert!(rig.attempted);
    assert!(rig.notice().expect("a notice").contains("`folder`"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_that_cannot_start_counts_as_attempted_and_leaves_its_notice() {
    let mut rig = Rig::new(no_tab());
    rig.automation.library = None;

    let _ = rig.run("gone.lua");

    assert!(rig.attempted);
    assert_eq!(rig.notice().as_deref(), Some(strings::SCRIPTS_UNAVAILABLE));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_panel_messages_and_hook_runs_are_not_attempts() {
    let mut rig = Rig::new(no_tab());
    rig.write("plain.lua", "print('x')\n");

    let _ = rig.update(Message::Panel(panel::Message::Refresh));
    assert!(!rig.attempted);
    let _ = rig.update(Message::Panel(panel::Message::Properties(
        "plain.lua".to_owned(),
    )));
    assert!(!rig.attempted);
    let _ = rig.update(pressed("plain.lua", &[], false, None));
    assert!(!rig.attempted, "a button bar press is not the drawer's");
    let _ = rig.finished().await;
}

/// Sets the modification time of `path`.
fn touch(path: &std::path::Path, time: std::time::SystemTime) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .expect("open")
        .set_modified(time)
        .expect("set the modification time");
}

fn hint_names(params: &parameters::ScriptParams, script: &str) -> Vec<String> {
    params
        .of(script)
        .iter()
        .map(|hint| hint.name.clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn script_params_lists_declared_names_and_choices_without_secrets() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "find.lua",
        &lua("", &format!("{FOLDER}{MODE}{PASSWORD}"), ""),
    );
    rig.write("plain.lua", "print('x')\n");
    rig.write("broken.lua", "-- transitus:parameters\n-- [[parameter\n");
    let names = rig.automation.script_names().expect("lists");

    let params = rig.automation.script_params(&names);

    assert_eq!(hint_names(&params, "find.lua"), ["folder", "mode"]);
    let mode = &params.of("find.lua")[1];
    let choices: Vec<&str> = mode.choices.iter().map(|c| c.value.as_str()).collect();
    assert_eq!(choices, ["fast", "safe"]);
    assert!(params.of("find.lua")[0].choices.is_empty());
    assert!(params.of("plain.lua").is_empty(), "no block");
    assert!(params.of("broken.lua").is_empty(), "an unparsable block");
    assert!(params.of("unknown.lua").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn script_params_reread_a_file_only_when_its_modification_time_changed() {
    let mut rig = Rig::new(no_tab());
    rig.write("find.lua", &lua("", FOLDER, ""));
    let path = rig
        .automation
        .library
        .as_ref()
        .expect("library")
        .root()
        .join("find.lua");
    let stamp = std::fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .expect("modified");
    let names = rig.automation.script_names().expect("lists");
    assert_eq!(
        hint_names(&rig.automation.script_params(&names), "find.lua"),
        ["folder"]
    );

    rig.write("find.lua", &lua("", MODE, ""));
    touch(&path, stamp);
    assert_eq!(
        hint_names(&rig.automation.script_params(&names), "find.lua"),
        ["folder"],
        "the same time is not reread"
    );

    touch(&path, stamp + Duration::from_secs(5));
    assert_eq!(
        hint_names(&rig.automation.script_params(&names), "find.lua"),
        ["mode"],
        "a new time is"
    );
}
