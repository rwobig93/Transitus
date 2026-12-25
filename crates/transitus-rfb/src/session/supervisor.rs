//! [`RfbConnection`]: the reconnecting lifecycle of a VNC connection around [`RfbSession`].

use std::fmt;
use std::future::Future;
use std::io;
use std::ops::ControlFlow;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::Instant;
use transitus_proto::attempts::ConnectAttempts;
use transitus_proto::lifecycle::{LadderStep, ReconnectLadder};
use transitus_proto::supervisor::{Cycle, Supervised, supervise};
use transitus_proto::timeout::pausable_timeout;

use super::established::{Ended, RfbSession};
use super::policy::{ReconnectPolicy, is_transient};
use super::{
    COMMAND_QUEUE, Command, DEFAULT_CONNECT_TIMEOUT, Events, FramebufferSink, LinkState,
    SessionEvent, SessionHandle, SessionOptions,
};
use crate::error::{FailureKind, RfbError, RfbFailure};
use crate::security::{BoxFuture, SecurityNegotiator};

/// Opens a fresh stream for one connection attempt.
pub type Connect<S> = Arc<dyn Fn() -> BoxFuture<'static, io::Result<S>> + Send + Sync>;

/// What the coming reconnect attempt uses, decided by the owner's [`RespecHook`].
pub enum Respec<S> {
    /// The stream opener and negotiator of the attempt before.
    Keep,
    /// These from this attempt on; view-only stays. `attempts`, when given, also applies as
    /// for [`Respec::Attempts`].
    Replace {
        connect: Connect<S>,
        negotiator: SecurityNegotiator,
        attempts: Option<ConnectAttempts>,
    },
    /// The stream opener and negotiator of the attempt before, with these attempts: the
    /// connect timeout of each try and how many tries a lost connection gets, counting from the
    /// next failure on.
    Attempts(ConnectAttempts),
    /// No more attempts: the connection ends with [`LinkState::Closed`] carrying the reason.
    Stop(String),
}

impl<S> fmt::Debug for Respec<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keep => f.write_str("Keep"),
            Self::Replace { .. } => f.write_str("Replace"),
            Self::Attempts(attempts) => f.debug_tuple("Attempts").field(attempts).finish(),
            Self::Stop(reason) => f.debug_tuple("Stop").field(reason).finish(),
        }
    }
}

/// Asked with the attempt number (1-based) after the backoff wait and before each reconnect
/// attempt; never before the first connect.
pub type RespecHook<S> = Box<dyn FnMut(u32) -> BoxFuture<'static, Respec<S>> + Send>;

/// Aborts the connection task when dropped.
#[derive(Debug)]
pub struct ConnectionTask(tokio::task::JoinHandle<()>);

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A running, reconnecting VNC connection: its handle, its events and its task (aborted on
/// drop). See [`crate::session`].
#[derive(Debug)]
pub struct RfbConnection {
    pub handle: SessionHandle,
    pub events: mpsc::UnboundedReceiver<SessionEvent>,
    pub task: ConnectionTask,
}

impl RfbConnection {
    /// Starts connecting on the current tokio runtime. `connect` opens a fresh stream for every
    /// attempt (a TCP socket, an SSH tunnel, ...). Events arrive on [`Self::events`].
    pub fn spawn<F, Fut, S>(
        connect: F,
        negotiator: SecurityNegotiator,
        options: SessionOptions,
        policy: ReconnectPolicy,
        sink: Box<dyn FramebufferSink>,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<S>> + Send + 'static,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, events) = mpsc::unbounded_channel();
        let deliver = move |event| tx.send(event).is_ok();
        let (handle, task) = Self::spawn_with(connect, negotiator, options, policy, sink, deliver);
        Self {
            handle,
            events,
            task,
        }
    }

    /// Like [`Self::spawn`], handing every event to `deliver` (false = the owner is gone, which
    /// ends the connection), for owners that tag and merge the events of many connections.
    pub fn spawn_with<F, Fut, S>(
        connect: F,
        negotiator: SecurityNegotiator,
        options: SessionOptions,
        policy: ReconnectPolicy,
        sink: Box<dyn FramebufferSink>,
        deliver: impl Fn(SessionEvent) -> bool + Send + Sync + 'static,
    ) -> (SessionHandle, ConnectionTask)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<S>> + Send + 'static,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connect: Connect<S> =
            Arc::new(move || -> BoxFuture<'static, io::Result<S>> { Box::pin(connect()) });
        Self::spawn_respec(connect, negotiator, options, policy, sink, deliver, None)
    }

    /// Like [`Self::spawn_with`], asking `respec` before every reconnect attempt what that
    /// attempt connects with (see [`Respec`]); `None` reconnects as [`Self::spawn_with`] does.
    pub fn spawn_respec<S>(
        connect: Connect<S>,
        negotiator: SecurityNegotiator,
        options: SessionOptions,
        policy: ReconnectPolicy,
        sink: Box<dyn FramebufferSink>,
        deliver: impl Fn(SessionEvent) -> bool + Send + Sync + 'static,
        respec: Option<RespecHook<S>>,
    ) -> (SessionHandle, ConnectionTask)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
        let redraw = Arc::new(AtomicBool::new(false));
        let mailbox = Arc::<Mutex<_>>::default();
        let handle = SessionHandle {
            tx,
            redraw: redraw.clone(),
            mailbox: Arc::clone(&mailbox),
        };
        let ladder = ReconnectLadder::new(policy, &options.connect);
        let supervisor = Supervisor {
            connect,
            respec,
            negotiator,
            options,
            ladder,
            sink,
            commands: rx,
            events: Events {
                deliver: Box::new(deliver),
                redraw,
                mailbox,
            },
        };
        let task = tokio::spawn(supervisor.run());
        (handle, ConnectionTask(task))
    }
}

async fn connect_once<S>(
    connect: &Connect<S>,
    negotiator: &SecurityNegotiator,
    options: &SessionOptions,
) -> Result<RfbSession<S>, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let stream = connect().await?;
    RfbSession::establish(stream, negotiator, options).await
}

struct Supervisor<S> {
    connect: Connect<S>,
    respec: Option<RespecHook<S>>,
    negotiator: SecurityNegotiator,
    options: SessionOptions,
    ladder: ReconnectLadder,
    sink: Box<dyn FramebufferSink>,
    commands: mpsc::Receiver<Command>,
    events: Events,
}

impl<S> Supervisor<S> {
    fn closed(&self, error: Option<RfbFailure>) {
        let _ = self
            .events
            .send(SessionEvent::Link(LinkState::Closed { error }));
    }
}

/// A panic unwinds the task without an end of its own, and the owner's event channel may stay
/// open, so it is told here. Nothing reconnects.
impl<S> Drop for Supervisor<S> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.closed(Some(RfbFailure::message(
                FailureKind::Protocol,
                "the VNC session stopped after an internal error",
            )));
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Supervisor<S> {
    async fn run(mut self) {
        supervise(&mut self).await;
    }

    /// The first-connect attempts; [`Self::take_attempts`] keeps them.
    fn connect_attempts(&self) -> u32 {
        self.options.connect.attempts()
    }

    /// Sends `event`; [`ControlFlow::Break`] when the owner is gone.
    fn send(&self, event: SessionEvent) -> ControlFlow<()> {
        if self.events.send(event) {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    }

    /// The bound on one connect attempt.
    fn connect_timeout(&self) -> Duration {
        self.options
            .connect
            .per_attempt()
            .unwrap_or(DEFAULT_CONNECT_TIMEOUT)
    }

    /// Takes the connect timeout of each try and the reconnect tries of `attempts`.
    fn take_attempts(&mut self, attempts: &ConnectAttempts) {
        let timeout = attempts.per_attempt().unwrap_or(self.connect_timeout());
        self.options.connect = ConnectAttempts::new(
            self.options.connect.attempts(),
            Some(timeout),
            self.options.connect.pause(),
        );
        let policy = ReconnectPolicy {
            max_attempts: attempts.reconnect_tries(),
            ..*self.ladder.policy()
        };
        self.ladder.set_policy(policy);
    }

    /// Sleeps before a reconnect attempt, still honouring commands: input is dropped (nothing
    /// to send it to), view-only is remembered, close ends it. False when the connection ends.
    async fn wait(&mut self, delay: Duration) -> bool {
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => return true,
                command = self.commands.recv() => match command {
                    None => return false,
                    Some(Command::Close) => {
                        self.closed(None);
                        return false;
                    }
                    Some(Command::ViewOnly(view_only)) => self.options.view_only = view_only,
                    Some(Command::SendClipboard(_, reply)) => {
                        let _ = reply.send(Err("reconnecting".to_owned()));
                    }
                    Some(Command::RequestClipboard(reply)) => {
                        let _ = reply.send(Err("reconnecting".to_owned()));
                    }
                    Some(_) => {}
                },
            }
        }
    }

    /// Ends the connection with `failure` as the reason `error` brought it down, ahead of it the
    /// I/O error behind it when there is one.
    fn failed(&self, error: &RfbError, failure: RfbFailure) {
        if let Some(io) = error.io_kind() {
            let at = error.failed_at().map(str::to_owned);
            let _ = self.events.send(SessionEvent::ErrorSource { io, at });
        }
        self.closed(Some(failure));
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Supervised for Supervisor<S> {
    type Error = RfbError;

    async fn begin(&mut self) -> ControlFlow<()> {
        self.send(SessionEvent::Link(LinkState::Connecting {
            attempt: 1,
            of: self.connect_attempts(),
            last_error: None,
        }))
    }

    async fn cycle(&mut self) -> Cycle<RfbError> {
        let timeout = self.connect_timeout();
        let connecting = connect_once(&self.connect, &self.negotiator, &self.options);
        let outcome = pausable_timeout(timeout, self.negotiator.prompting(), connecting)
            .await
            .unwrap_or(Err(RfbError::TimedOut(timeout)));
        let session = match outcome {
            Ok(session) => session,
            Err(error) => return Cycle::Failed { error, ran: false },
        };
        self.ladder.up();
        self.events.forget_layouts();
        if self
            .send(SessionEvent::Connected(session.info().clone()))
            .is_break()
        {
            return Cycle::Done;
        }
        let up_since = Instant::now();
        match session
            .run(self.sink.as_mut(), &mut self.commands, &self.events)
            .await
        {
            Ok(Ended::Closed) => {
                self.closed(None);
                Cycle::Done
            }
            Ok(Ended::OwnerGone) => Cycle::Done,
            Err(error) => {
                self.ladder.ran(up_since.elapsed());
                Cycle::Failed { error, ran: true }
            }
        }
    }

    fn step(&mut self, error: &RfbError, _ran: bool) -> LadderStep {
        self.ladder.failed(is_transient(error))
    }

    async fn connect_again(
        &mut self,
        error: RfbError,
        attempt: u32,
        delay: Duration,
    ) -> ControlFlow<()> {
        if !self.wait(delay).await {
            return ControlFlow::Break(());
        }
        self.send(SessionEvent::Link(LinkState::Connecting {
            attempt,
            of: self.connect_attempts(),
            last_error: Some(RfbFailure::of(&error, false)),
        }))
    }

    async fn reconnect(
        &mut self,
        error: RfbError,
        attempt: u32,
        delay: Duration,
    ) -> ControlFlow<()> {
        let state = LinkState::Reconnecting {
            attempt,
            max_attempts: self.ladder.policy().max_attempts,
            delay,
            reason: RfbFailure::of(&error, true),
        };
        self.send(SessionEvent::Link(state))?;
        if !self.wait(delay).await {
            return ControlFlow::Break(());
        }
        let Some(respec) = self.respec.as_mut() else {
            return ControlFlow::Continue(());
        };
        match respec(attempt).await {
            Respec::Keep => {}
            Respec::Replace {
                connect,
                negotiator,
                attempts,
            } => {
                self.connect = connect;
                self.negotiator = negotiator;
                if let Some(attempts) = attempts {
                    self.take_attempts(&attempts);
                }
            }
            Respec::Attempts(attempts) => self.take_attempts(&attempts),
            Respec::Stop(reason) => {
                self.closed(Some(RfbFailure::message(FailureKind::Stopped, reason)));
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    async fn give_up(&mut self, error: RfbError) {
        // The ladder's step leaves `was_up` as it was.
        let was_up = self.ladder.was_up();
        if was_up && is_transient(&error) {
            let detail = format!(
                "{error} (gave up after {} reconnect attempts)",
                self.ladder.policy().max_attempts
            );
            return self.failed(&error, RfbFailure::of(&error, true).with_detail(detail));
        }
        self.failed(&error, RfbFailure::of(&error, was_up));
    }
}
