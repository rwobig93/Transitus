use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::display::{DesktopLayout, ResizeNegotiator};
use crate::session::tests::{lost, untrusted};

fn redirection_to(host: &str) -> Box<ServerRedirectionPdu> {
    Box::new(ServerRedirectionPdu {
        session_id: 5,
        target_fqdn: Some(host.into()),
        ..ServerRedirectionPdu::default()
    })
}

fn test_context() -> (Context, mpsc::Receiver<RdpEvent>) {
    let (_commands, command_rx) = mpsc::channel(8);
    let (events, event_rx) = mpsc::channel(256);
    let cx = Context {
        commands: command_rx,
        events,
        negotiator: ResizeNegotiator::new(DesktopLayout::default(), None),
        close: CancellationToken::new(),
        shown: false,
    };
    (cx, event_rx)
}

fn redirecting(events: &mut mpsc::Receiver<RdpEvent>) -> Vec<String> {
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let RdpEvent::Redirecting { endpoint } = event {
            seen.push(endpoint);
        }
    }
    seen
}

/// Answers each attempt with the next scripted outcome and records its target.
struct ScriptedAttempts {
    script: VecDeque<Result<Attempted<String>, RdpError>>,
    targets: Vec<String>,
}

impl ScriptedAttempts {
    fn new(script: Vec<Result<Attempted<String>, RdpError>>) -> Self {
        Self {
            script: script.into(),
            targets: Vec::new(),
        }
    }
}

impl Attempt for ScriptedAttempts {
    type Connected = String;

    async fn attempt(
        &mut self,
        target: &Target,
        dialer: &Dialer,
        _cx: &mut Context,
    ) -> Result<Attempted<String>, RdpError> {
        self.targets.push(target.endpoint());
        // Records where the route points the dialer.
        let _ = dialer.dial().await;
        self.script
            .pop_front()
            .unwrap_or_else(|| Err(RdpError::Io("script ended".into())))
    }
}

fn redirected_to(host: &str) -> Result<Attempted<String>, RdpError> {
    Ok(Attempted::Redirected(redirection_to(host)))
}

fn reached() -> Result<Attempted<String>, RdpError> {
    Ok(Attempted::Connected("done".into()))
}

/// A dialer that records its destinations and never connects.
fn recording_dialer(dialled: &Arc<Mutex<Vec<String>>>) -> Dialer {
    let dialled = dialled.clone();
    Dialer::routed("farm", 3389, move |host, port| {
        dialled
            .lock()
            .expect("dialled")
            .push(format!("{host}:{port}"));
        Box::pin(async { Err(std::io::Error::other("closed")) })
    })
}

fn farm() -> Target {
    Target {
        host: "farm".into(),
        port: 3389,
        hop: None,
    }
}

#[tokio::test]
async fn redirects_are_followed_hop_by_hop_through_the_same_route() {
    let dialled = Arc::default();
    let mut attempts = ScriptedAttempts::new(vec![
        redirected_to("host1"),
        redirected_to("host2"),
        reached(),
    ]);
    let (mut cx, mut events) = test_context();

    let (connected, target) = Route::default()
        .connect(&mut attempts, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect("connected");

    assert_eq!(connected, "done");
    assert_eq!(target.endpoint(), "host2:3389");
    let hops = ["farm:3389", "host1:3389", "host2:3389"];
    assert_eq!(attempts.targets, hops);
    assert_eq!(*dialled.lock().expect("dialled"), hops, "the route follows");
    assert_eq!(redirecting(&mut events), ["host1:3389", "host2:3389"]);
}

#[tokio::test]
async fn the_fourth_redirect_of_a_connect_fails() {
    let dialled = Arc::default();
    let mut attempts = ScriptedAttempts::new(vec![
        redirected_to("a"),
        redirected_to("b"),
        redirected_to("c"),
        redirected_to("d"),
        reached(),
    ]);
    let (mut cx, _events) = test_context();

    let error = Route::default()
        .connect(&mut attempts, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect_err("too many redirects");

    assert!(
        matches!(&error, RdpError::Protocol(reason) if reason.contains("more than 3 times")),
        "{error:?}"
    );
    assert_eq!(
        attempts.targets.len(),
        4,
        "the fourth redirect is not followed"
    );
}

#[tokio::test]
async fn an_untrusted_certificate_at_a_target_keeps_it_for_the_retry() {
    let dialled = Arc::default();
    let mut route = Route::default();
    let (mut cx, _events) = test_context();
    let mut first = ScriptedAttempts::new(vec![redirected_to("host1"), Err(untrusted())]);
    let error = route
        .connect(&mut first, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect_err("untrusted");
    assert!(matches!(error, RdpError::Untrusted(_)));

    let mut retry = ScriptedAttempts::new(vec![reached()]);
    route
        .connect(&mut retry, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect("connected");

    assert_eq!(retry.targets, ["host1:3389"], "straight to the target");
    assert_eq!(
        dialled.lock().expect("dialled").last().map(String::as_str),
        Some("host1:3389")
    );
}

#[tokio::test]
async fn any_other_failure_sends_the_next_attempt_to_the_saved_server() {
    let dialled = Arc::default();
    let mut route = Route::default();
    let (mut cx, _events) = test_context();
    let mut first = ScriptedAttempts::new(vec![redirected_to("host1"), Err(lost())]);
    route
        .connect(&mut first, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect_err("lost");

    let mut retry = ScriptedAttempts::new(vec![reached()]);
    route
        .connect(&mut retry, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect("connected");

    assert_eq!(retry.targets, ["farm:3389"]);
}

#[tokio::test]
async fn an_untrusted_certificate_at_the_saved_server_leaves_no_target_behind() {
    let dialled = Arc::default();
    let mut route = Route::default();
    let (mut cx, _events) = test_context();
    let mut first = ScriptedAttempts::new(vec![Err(untrusted())]);
    route
        .connect(&mut first, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect_err("untrusted");

    let mut retry = ScriptedAttempts::new(vec![reached()]);
    route
        .connect(&mut retry, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect("connected");

    assert_eq!(retry.targets, ["farm:3389"]);
}

#[tokio::test]
async fn a_redirect_through_a_fixed_route_fails_clearly() {
    let mut attempts = ScriptedAttempts::new(vec![redirected_to("host1"), reached()]);
    let fixed = Dialer::new(|| Box::pin(async { Err(std::io::Error::other("closed")) }));
    let (mut cx, _events) = test_context();

    let error = Route::default()
        .connect(&mut attempts, farm(), fixed, &mut cx)
        .await
        .expect_err("cannot follow");

    assert!(
        matches!(&error, RdpError::Protocol(reason) if reason.contains("cannot follow")),
        "{error:?}"
    );
    assert_eq!(attempts.targets, ["farm:3389"]);
}

#[test]
fn a_mid_session_redirect_needs_a_route_that_can_follow() {
    let pdu = redirection_to("host1");
    let fixed = Dialer::new(|| Box::pin(async { Err(std::io::Error::other("closed")) }));
    let routed = Dialer::tcp("farm", 3389);

    let fixed = Route::default().follow(&pdu, &farm(), &fixed);
    let routed = Route::default().follow(&pdu, &farm(), &routed);

    assert!(fixed.is_err());
    assert_eq!(routed.expect("followed").0.endpoint(), "host1:3389");
}
