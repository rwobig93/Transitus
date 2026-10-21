//! Runs from the Scripts panel with declared parameters: the form, what it hands the script,
//! and the tab a run is bound to, with this test playing the UI thread.

use super::*;
use crate::automation::prompt::{Edit, ManualClock};
use crate::file_browser::tests::outputs;

const RUN_TIMEOUT: Duration = Duration::from_secs(20);

const FOLDER: &str = "[[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n";
const MODE: &str = "[[parameter]]\nname = \"mode\"\ntype = \"choice\"\n\
    choices = [\"fast\", \"safe\"]\ndefault = \"safe\"\n";
const PASSWORD: &str = "[[parameter]]\nname = \"password\"\ntype = \"secret\"\nrequired = true\n";

/// A Lua script with `parameters` (TOML) declared and `body` after them.
fn lua(header: &str, parameters: &str, body: &str) -> String {
    let comment =
        |text: &str| -> String { text.lines().map(|line| format!("-- {line}\n")).collect() };
    format!(
        "{}-- transitus:parameters\n{}{body}\n",
        comment(header),
        comment(parameters)
    )
}

fn no_tab() -> Harness {
    Harness::new(OneTransport(Mutex::new(VecDeque::new())))
}

/// The scripts panel and the automation over a harness.
struct Rig {
    h: Harness,
    automation: Automation,
    panels: Panels<crate::app::Message>,
    rdp: RdpSessions,
    rx: mpsc::UnboundedReceiver<Event>,
    clock: Arc<ManualClock>,
}

impl Rig {
    fn new(h: Harness) -> Self {
        let mut automation = Automation::default();
        let mut panels = Panels::<crate::app::Message>::default();
        panels
            .register(ScriptsPanel::default(), crate::panels::Slot::Bottom)
            .expect("register");
        let _ = automation.open(
            h.dir.path(),
            h.dir.path(),
            &h.dir.path().join(ScriptLibrary::DIR_NAME),
            LockedFields::default(),
            VaultSlot::default(),
            &mut panels,
        );
        let clock = ManualClock::new();
        automation.prompts = prompt::ScriptPrompts::with_clock(clock.clone());
        let (events, rx) = mpsc::unbounded_channel();
        automation.events = events;
        Self {
            h,
            automation,
            panels,
            rdp: RdpSessions::default(),
            rx,
            clock,
        }
    }

    fn write(&self, name: &str, source: &str) {
        let library = self.automation.library.as_ref().expect("library");
        std::fs::write(library.root().join(name), source).expect("script");
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        self.automation
            .update(
                message,
                &mut self.h.sessions,
                &mut self.rdp,
                &mut self.h.windows,
                &mut self.panels,
            )
            .task
    }

    fn run(&mut self, name: &str) -> Task<Message> {
        self.update(Message::Panel(panel::Message::Run(name.to_owned())))
    }

    fn run_with_form(&mut self, name: &str) -> Task<Message> {
        self.update(Message::Panel(panel::Message::RunAsk(name.to_owned())))
    }

    fn panel(&mut self) -> &mut ScriptsPanel {
        self.panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .expect("scripts panel")
    }

    fn notice(&mut self) -> Option<String> {
        self.panel().notice().map(str::to_owned)
    }

    /// Answers the dialog on screen once it has been there long enough.
    fn answer(&mut self, messages: impl IntoIterator<Item = prompt::Message>) {
        self.clock.advance(prompt::ARMING_DELAY);
        for message in messages {
            let _ = self.update(Message::Prompt(message));
        }
    }

    /// Delivers what the form's task yields once its dialog is answered; the messages are
    /// returned as they were delivered.
    fn deliver(&mut self, task: Task<Message>) -> Vec<Message> {
        let messages = outputs(task);
        for message in messages.clone() {
            let _ = self.update(message);
        }
        messages
    }

    /// Waits for the run that started and returns whether it succeeded, with its lines.
    async fn finished(&mut self) -> (bool, Vec<String>) {
        let mut lines = Vec::new();
        loop {
            match tokio::time::timeout(RUN_TIMEOUT, self.rx.recv())
                .await
                .expect("the run reports")
                .expect("open")
            {
                Event::Run(_, RunEvent::Line(_, line)) => lines.push(line),
                Event::Run(_, RunEvent::Finished { succeeded }) => return (succeeded, lines),
                _ => {}
            }
        }
    }

    fn nothing_started(&mut self) -> bool {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_button_hook_gets_its_values_checked_but_never_a_form() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "hooked.lua",
        &lua(
            "",
            &format!("{FOLDER}{MODE}"),
            "print(transitus.args.folder, transitus.args.mode)",
        ),
    );
    let args = |pairs: &[&str]| {
        HookArgs::new(
            pairs
                .iter()
                .map(|pair| HookArg::parse(pair).expect("arg"))
                .collect(),
        )
        .expect("args")
    };

    let missing = rig.update(Message::Event(Event::Hook(
        "hooked.lua".to_owned(),
        args(&[]),
    )));
    assert_eq!(missing.units(), 0);
    assert!(!rig.automation.has_prompt(), "a hook does not ask");
    let notice = rig.notice().expect("a notice");
    assert!(notice.contains("`folder`"), "{notice}");
    assert!(rig.nothing_started());

    let _ = rig.update(Message::Event(Event::Hook(
        "hooked.lua".to_owned(),
        args(&["folder=/srv"]),
    )));
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["/srv\tsafe"]);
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
