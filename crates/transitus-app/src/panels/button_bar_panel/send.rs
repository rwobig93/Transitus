//! Writing a send step by step: delivery, the unlock ask, pauses between chunks and failures.

use super::*;

impl ButtonBarPanel {
    /// [`deliver`](Self::deliver) for a click answered in the panel's own popup, which is a
    /// modal itself: the sends held behind it are written first, so they cannot land after
    /// this click's first chunk.
    pub(super) fn deliver_after_held(
        &mut self,
        send: GroupSend,
        sink: &dyn SendSink,
    ) -> Task<Message> {
        let mut tasks: Vec<_> = self
            .modal
            .take_held()
            .into_iter()
            .map(|plan| self.run(plan, sink))
            .collect();
        tasks.push(self.deliver(send, sink));
        Task::batch(tasks)
    }

    /// Starts every plan of `send` and reports how it went when more than one session is
    /// involved or one was skipped.
    pub(super) fn deliver(&mut self, send: GroupSend, sink: &dyn SendSink) -> Task<Message> {
        self.acted = true;
        let (mut tasks, mut failure, mut failed, mut skipped) = (Vec::new(), None, 0, 0);
        let (mut locked, mut fetching) = (Vec::new(), false);
        for plan in &send.plans {
            match self.advance(plan, sink) {
                Ok(written) => {
                    tasks.push(written.task);
                    skipped = skipped.max(written.skipped);
                }
                Err(SendError::Failed(err)) => {
                    failed += 1;
                    failure = Some(err);
                }
                Err(SendError::VaultLocked(plan)) => locked.push(*plan),
                Err(SendError::Fetch(plan, fetch)) => {
                    fetching = true;
                    tasks.push(Self::after_fetch(*plan, fetch));
                }
            }
        }
        // The count is reported only when nothing waits on the vault or a credential source:
        // those sends finish later.
        self.notice = if send.is_reported() && locked.is_empty() && !fetching {
            Some(strings::button_bars_group_sent(
                send.plans.len() - failed,
                &send.not_connected,
                &send.no_text,
                failure.as_deref(),
            ))
        } else {
            failure
        };
        self.note_skipped(skipped);
        if !locked.is_empty() {
            tasks.push(self.ask_unlock(locked));
        }
        Task::batch(tasks)
    }

    /// One request to unlock the vault for every plan that waits on it; the answer comes back
    /// as [`Message::VaultAnswered`].
    pub(super) fn ask_unlock(&self, plans: Vec<SendPlan>) -> Task<Message> {
        match &self.unlock {
            Some(unlock) => Task::perform(unlock.ask(), move |unlocked| {
                Message::VaultAnswered(plans, unlocked)
            }),
            None => Task::none(),
        }
    }

    /// Adds to the notice that characters had no key on a VNC or RDP tab.
    pub(super) fn note_skipped(&mut self, skipped: usize) {
        if skipped == 0 {
            return;
        }
        let note = strings::desktop_keys_skipped(skipped);
        self.notice = Some(match self.notice.take() {
            Some(notice) => format!("{notice}; {note}"),
            None => note,
        });
    }

    /// Writes the plan's chunks from `plan.next`; a delay ends the call with the task that
    /// resumes after it.
    pub(super) fn run(&mut self, plan: SendPlan, sink: &dyn SendSink) -> Task<Message> {
        match self.advance(&plan, sink) {
            Ok(written) => {
                self.note_skipped(written.skipped);
                written.task
            }
            Err(SendError::Failed(notice)) => {
                self.notice = Some(notice);
                Task::none()
            }
            Err(SendError::VaultLocked(plan)) => self.ask_unlock(vec![*plan]),
            Err(SendError::Fetch(plan, fetch)) => Self::after_fetch(*plan, fetch),
        }
    }

    /// The task that reads `plan`'s linked credentials off the UI thread and comes back as
    /// [`Message::Fetched`] to write the chunk that needs them.
    pub(super) fn after_fetch(
        plan: SendPlan,
        fetch: BoxFuture<'static, ChunkLinks>,
    ) -> Task<Message> {
        Task::perform(fetch, move |links| {
            Message::Fetched(SendPlan {
                links: Some(Arc::new(links)),
                ..plan
            })
        })
    }

    pub(super) fn advance(
        &self,
        plan: &SendPlan,
        sink: &dyn SendSink,
    ) -> Result<Written, SendError> {
        let chunks = plan.text.chunks();
        let mut skipped = 0;
        for (index, chunk) in chunks.iter().enumerate().skip(plan.next) {
            match chunk {
                Chunk::Delay(delay) => {
                    return Ok(Written {
                        task: sleep(*delay, plan.at(index + 1)),
                        skipped,
                    });
                }
                Chunk::Write(segments) => skipped += self.write(plan, index, segments, sink)?,
            }
        }
        Ok(Written {
            task: Task::none(),
            skipped,
        })
    }

    /// Resolves the chunk `index` (`segments`) and hands it to the session; the only place a
    /// secret is read. A VNC tab is typed into, and the number of characters it had no key for
    /// comes back. A tab a script run holds, or a locked vault, stops the chunk before anything
    /// of it is written; so does a linked credential not read yet, which is read off the UI
    /// thread first ([`SendError::Fetch`]).
    pub(super) fn write(
        &self,
        plan: &SendPlan,
        index: usize,
        segments: &[Segment],
        sink: &dyn SendSink,
    ) -> Result<usize, SendError> {
        if let Some(script) = sink.held_by(plan.tab) {
            return Err(SendError::Failed(strings::scripts_tab_busy(&script)));
        }
        let decided;
        let links = match plan.links.as_deref().filter(|links| links.chunk == index) {
            Some(links) => Some(links),
            None => match self
                .links
                .as_ref()
                .map(|reader| reader.open(index, segments, plan.reader))
            {
                None | Some(LinkOpening::Ready(None)) => None,
                Some(LinkOpening::Ready(Some(blocked))) => {
                    decided = blocked;
                    Some(&decided)
                }
                Some(LinkOpening::Fetch(fetch)) => {
                    return Err(SendError::Fetch(Box::new(plan.at(index)), fetch));
                }
            },
        };
        let secrets = ChunkSecrets {
            vault: &*self.secrets,
            links,
            locked: self.links.as_ref().map(|reader| &reader.locked),
            blocked: Cell::new(false),
        };
        let resolved = VariableResolver {
            context: &plan.context,
            secrets: &secrets,
            answers: &plan.answers,
        }
        .resolve(segments)
        .map_err(|err| self.resolve_failure(plan, index, &err, secrets.blocked.get()))?;
        tracing::debug!(tab = ?plan.tab, sent = resolved.log_text(), "button bar text sent");
        match plan.kind {
            TabKind::Terminal => resolved
                .write_with(|bytes| sink.send(plan.tab, bytes))
                .then_some(0)
                .ok_or_else(|| SendError::Failed(strings::BUTTON_BARS_SEND_FAILED.to_owned())),
            TabKind::Vnc | TabKind::Rdp => resolved
                .write_pieces_with(|pieces| sink.type_pieces(plan.tab, pieces))
                .map_err(|refusal| {
                    let rdp = plan.kind == TabKind::Rdp;
                    SendError::Failed(strings::desktop_send_refused(rdp, refusal))
                }),
        }
    }

    /// A locked vault asks a click's user to unlock it, once per plan; a source the policy
    /// blocks (`blocked`) says so; any other failure is a notice.
    pub(super) fn resolve_failure(
        &self,
        plan: &SendPlan,
        chunk: usize,
        err: &ResolveError,
        blocked: bool,
    ) -> SendError {
        if blocked {
            return SendError::Failed(strings::CREDENTIAL_SOURCE_BLOCKED.to_owned());
        }
        let locked = matches!(
            err,
            ResolveError::Secret {
                source: SecretError::Locked,
                ..
            }
        );
        let unavailable = matches!(
            err,
            ResolveError::Secret {
                source: SecretError::Unavailable,
                ..
            }
        );
        if unavailable && self.vault_unopened() {
            SendError::Failed(strings::BUTTON_BARS_VAULT_UNOPENED.to_owned())
        } else if locked
            && self.unlock.is_some()
            && !plan.asked_unlock
            && plan.reader == Reader::Attended
        {
            SendError::VaultLocked(Box::new(plan.at(chunk)))
        } else {
            SendError::Failed(strings::button_bars_resolve_error(err))
        }
    }
}

/// A task that yields `plan` as [`Message::Resume`] after `delay`.
pub(super) fn sleep(delay: Duration, plan: SendPlan) -> Task<Message> {
    Task::perform(
        async move {
            tokio::time::sleep(delay).await;
            plan
        },
        Message::Resume,
    )
}
