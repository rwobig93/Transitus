//! The consent marker of the Scripts panel: it follows a consent given in the run-time question
//! without a restart, and its review allows the risky grants without a run, so a trigger's
//! unattended run passes until the manifest changes.

use iced::futures::StreamExt;
use transitus_core::model::TriggerKind;
use transitus_script::host::ScriptConsents;

use super::parameters::{Rig, no_tab};
use super::*;
use crate::automation::caps::ConsentState;

/// A script whose manifest lets it run a program, which it may not grant itself.
const EXEC: &str = "-- transitus:capabilities\n-- exec = [\"ping\"]\nprint('ran')\n";

const TIMEOUT: Duration = Duration::from_secs(20);

impl Rig {
    /// Runs `task` to its end, the way the app's runtime does, and delivers what it yields.
    async fn settle(&mut self, task: Task<Message>) {
        let mut pending = vec![task];
        while let Some(task) = pending.pop() {
            let Some(stream) = iced_runtime::task::into_stream(task) else {
                continue;
            };
            let messages: Vec<Message> = tokio::time::timeout(
                TIMEOUT,
                stream
                    .filter_map(|action| async move {
                        match action {
                            iced_runtime::Action::Output(message) => Some(message),
                            _ => None,
                        }
                    })
                    .collect(),
            )
            .await
            .expect("the task ends");
            for message in messages {
                pending.push(self.update(message));
            }
        }
    }

    /// Lists the library and reads every manifest.
    async fn listed(&mut self) {
        let task = self.update(Message::Panel(panel::Message::Refresh));
        self.settle(task).await;
    }

    fn consent(&mut self, name: &str) -> ConsentState {
        self.panel().details(name).expect("listed").caps.consent
    }

    fn consents(&self) -> ScriptConsents {
        ScriptConsents::in_config_dir(self.h.dir.path())
    }

    /// Waits for the run that started to end and settles what its end asks for.
    async fn ended(&mut self) -> bool {
        loop {
            let event = tokio::time::timeout(TIMEOUT, self.rx.recv())
                .await
                .expect("the run reports")
                .expect("open");
            let finished = match &event {
                Event::Run(_, RunEvent::Finished { succeeded }) => Some(*succeeded),
                _ => None,
            };
            let task = self.update(Message::Event(event));
            if let Some(succeeded) = finished {
                self.settle(task).await;
                return succeeded;
            }
        }
    }

    /// An unattended run of `name`, as a trigger starts it.
    async fn triggered(&mut self, name: &str) -> bool {
        let _ = self.trigger(name, TriggerKind::EveryUnlock);
        self.ended().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_marker_shows_allowed_after_a_run_by_hand_was_allowed() {
    let mut rig = Rig::new(no_tab());
    rig.write("exec.lua", EXEC);
    rig.listed().await;
    assert_eq!(rig.consent("exec.lua"), ConsentState::Needed);

    let _ = rig.run("exec.lua");
    let Event::Host(question) = tokio::time::timeout(TIMEOUT, rig.rx.recv())
        .await
        .expect("the question")
        .expect("open")
    else {
        panic!("the consent question first");
    };
    let _ = rig.update(Message::Event(Event::Host(question)));
    rig.answer([prompt::Message::Yes]);

    assert!(rig.ended().await);
    assert_eq!(rig.consent("exec.lua"), ConsentState::Allowed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_and_allow_lets_a_triggered_run_pass_until_the_manifest_changes() {
    let mut rig = Rig::new(no_tab());
    rig.write("exec.lua", EXEC);
    rig.listed().await;
    assert!(!rig.triggered("exec.lua").await, "no consent yet");

    let _ = rig.update(Message::Panel(panel::Message::ReviewConsent(
        "exec.lua".to_owned(),
    )));
    assert!(rig.panel().is_reviewing_consent());
    let allowed = rig.update(Message::Panel(panel::Message::AllowConsent));
    rig.settle(allowed).await;

    assert!(!rig.panel().is_reviewing_consent());
    assert_eq!(rig.consent("exec.lua"), ConsentState::Allowed);
    assert!(!rig.automation.has_prompt());
    assert!(rig.triggered("exec.lua").await, "allowed without a run");

    rig.write("exec.lua", &EXEC.replace("\"ping\"", "\"ping\", \"curl\""));
    rig.listed().await;
    assert_eq!(rig.consent("exec.lua"), ConsentState::Needed);
    assert!(
        !rig.triggered("exec.lua").await,
        "a changed manifest asks again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_the_review_records_nothing() {
    let mut rig = Rig::new(no_tab());
    rig.write("exec.lua", EXEC);
    rig.listed().await;

    let _ = rig.update(Message::Panel(panel::Message::ReviewConsent(
        "exec.lua".to_owned(),
    )));
    let _ = rig.update(Message::Panel(panel::Message::CancelConsent));
    let late = rig.update(Message::Panel(panel::Message::AllowConsent));
    rig.settle(late).await;

    assert!(!rig.consents().file().exists());
    assert_eq!(rig.consent("exec.lua"), ConsentState::Needed);
    assert!(!rig.triggered("exec.lua").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_in_the_properties_window_returns_the_script_to_needed_and_stops_triggered_runs() {
    use crate::automation::script_windows::properties::{Message as Props, PropertiesWindow};

    let mut rig = Rig::new(no_tab());
    rig.write("exec.lua", EXEC);
    rig.write("other.lua", EXEC);
    rig.listed().await;
    for name in ["exec.lua", "other.lua"] {
        let _ = rig.update(Message::Panel(panel::Message::ReviewConsent(
            name.to_owned(),
        )));
        let allowed = rig.update(Message::Panel(panel::Message::AllowConsent));
        rig.settle(allowed).await;
    }
    assert_eq!(rig.consent("exec.lua"), ConsentState::Allowed);
    assert!(rig.triggered("exec.lua").await);

    let details = rig.panel().details("exec.lua").expect("listed");
    assert!(details.caps.consent_revoke.is_some());
    let mut window = PropertiesWindow::new("exec.lua".to_owned(), details);
    let revoking = window.update(Props::RevokeConsent);
    let stream = iced_runtime::task::into_stream(revoking.task).expect("a task");
    let answers: Vec<Props> = stream
        .filter_map(|action| async move {
            match action {
                iced_runtime::Action::Output(message) => Some(message),
                _ => None,
            }
        })
        .collect()
        .await;
    let [Props::ConsentRevoked(Ok(()))] = &answers[..] else {
        panic!("{answers:?}");
    };
    let done = window.update(answers[0].clone());
    assert!(done.settings_saved);

    rig.listed().await;
    assert_eq!(rig.consent("exec.lua"), ConsentState::Needed);
    assert!(
        rig.panel()
            .details("exec.lua")
            .expect("listed")
            .caps
            .consent_review
            .is_some(),
        "the review is rebuilt"
    );
    assert_eq!(rig.consent("other.lua"), ConsentState::Allowed);
    assert!(!rig.triggered("exec.lua").await, "asks again after revoke");
    assert!(rig.triggered("other.lua").await, "other consents stay");
}
