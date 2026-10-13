//! The questions a transfer asks when its destination names already exist, as a state machine
//! with no window, file system or async in it.
//!
//! One user gesture is one transfer action of N items (see `action`). The destinations of all of
//! them are looked at up front; the ones that exist become [`Conflict`]s in a [`ConflictQueue`],
//! and the popup asks about the current one at a time:
//!
//! - **Replace** overwrites the existing item (a folder is merged into: same-name files are
//!   replaced, other files stay), **Rename** saves the incoming item under the next free
//!   `name (2)`, **Cancel** skips that one item;
//! - when more than one conflict is pending the popup also offers **Replace all**, **Rename all**
//!   and **Cancel all**: the answer applies to the current item and to every later conflict of the
//!   same action, then the queue is done. Cancel all drops the conflicting items still waiting;
//!   items without a conflict are never in the queue and still transfer;
//! - Replace is offered only when the incoming and the existing item are the same kind (file over
//!   file, folder over folder). A later conflict that cannot be replaced is asked on its own
//!   under a stored Replace all, and the stored answer goes on for the items after it;
//! - Escape is a single Cancel, never Cancel all.

use std::collections::VecDeque;

use transitus_ssh::sftp::EntryKind;

/// A button of the conflict popup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Replace,
    Rename,
    Cancel,
    ReplaceAll,
    RenameAll,
    CancelAll,
}

impl Answer {
    fn applies_to_all(self) -> bool {
        matches!(self, Self::ReplaceAll | Self::RenameAll | Self::CancelAll)
    }

    fn replaces(self) -> bool {
        matches!(self, Self::Replace | Self::ReplaceAll)
    }
}

/// What happens to one conflicting item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Replace,
    Rename,
    Skip,
}

/// The answer an "all" button leaves for the conflicts that follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyAll {
    Replace,
    Rename,
    Cancel,
}

/// One item of the action whose destination already exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// The item's position in the action.
    pub index: usize,
    /// What is at the destination.
    pub existing: EntryKind,
    /// What is being sent, when known (a typed download does not know what the server holds).
    pub incoming: Option<EntryKind>,
}

impl Conflict {
    /// Whether Replace is possible: a file over a file or a folder over a folder. An unknown
    /// incoming kind counts as a file, so it replaces an existing file only.
    pub fn can_replace(&self) -> bool {
        matches!(
            (self.existing, self.incoming),
            (EntryKind::File, None | Some(EntryKind::File))
                | (EntryKind::Dir, Some(EntryKind::Dir))
        )
    }
}

/// The verdict of a button, and the stored answer when it was an "all" button.
pub fn answer_verdict(answer: Answer) -> (Verdict, Option<ApplyAll>) {
    match answer {
        Answer::Replace => (Verdict::Replace, None),
        Answer::Rename => (Verdict::Rename, None),
        Answer::Cancel => (Verdict::Skip, None),
        Answer::ReplaceAll => (Verdict::Replace, Some(ApplyAll::Replace)),
        Answer::RenameAll => (Verdict::Rename, Some(ApplyAll::Rename)),
        Answer::CancelAll => (Verdict::Skip, Some(ApplyAll::Cancel)),
    }
}

/// What the stored "all" answer decides for `conflict`; `None` means the item is asked. Replace
/// all never replaces what cannot be replaced.
pub fn policy_verdict(policy: Option<ApplyAll>, conflict: &Conflict) -> Option<Verdict> {
    match policy? {
        ApplyAll::Rename => Some(Verdict::Rename),
        ApplyAll::Cancel => Some(Verdict::Skip),
        ApplyAll::Replace => conflict.can_replace().then_some(Verdict::Replace),
    }
}

/// Where the queue stands after an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// The popup asks about [`ConflictQueue::current`].
    Ask,
    /// Every conflict has a verdict, as `(item index, verdict)` in the order they were decided.
    Done(Vec<(usize, Verdict)>),
}

/// The conflicts of one action, asked one after the other.
#[derive(Clone, Debug)]
pub struct ConflictQueue {
    total: usize,
    conflicts: usize,
    pending: VecDeque<Conflict>,
    policy: Option<ApplyAll>,
    verdicts: Vec<(usize, Verdict)>,
}

impl ConflictQueue {
    /// The queue of `conflicts` (in item order) among an action of `total` items.
    pub fn new(total: usize, conflicts: Vec<Conflict>) -> Self {
        Self {
            total,
            conflicts: conflicts.len(),
            pending: conflicts.into(),
            policy: None,
            verdicts: Vec::new(),
        }
    }

    /// The conflict the popup asks about.
    pub fn current(&self) -> Option<&Conflict> {
        self.pending.front()
    }

    /// Items in the action, conflicting or not.
    pub fn total(&self) -> usize {
        self.total
    }

    /// Items of the action that already exist.
    pub fn conflicts(&self) -> usize {
        self.conflicts
    }

    /// Whether the popup offers the "all" buttons: more than one conflict is still waiting, the
    /// current one included.
    pub fn offers_all(&self) -> bool {
        self.pending.len() > 1
    }

    /// Whether the popup offers Replace (and Replace all) for the current conflict.
    pub fn offers_replace(&self) -> bool {
        self.current().is_some_and(Conflict::can_replace)
    }

    /// Takes the answer to the current conflict, then decides every following conflict the stored
    /// "all" answer covers. An answer the popup could not have sent is ignored.
    pub fn answer(&mut self, answer: Answer) -> Progress {
        if self.pending.is_empty() {
            return Progress::Done(std::mem::take(&mut self.verdicts));
        }
        if (answer.applies_to_all() && !self.offers_all())
            || (answer.replaces() && !self.offers_replace())
        {
            return Progress::Ask;
        }
        let (verdict, policy) = answer_verdict(answer);
        if policy.is_some() {
            self.policy = policy;
        }
        self.decide(verdict);
        while let Some(conflict) = self.pending.front() {
            match policy_verdict(self.policy, conflict) {
                Some(verdict) => self.decide(verdict),
                None => return Progress::Ask,
            }
        }
        Progress::Done(std::mem::take(&mut self.verdicts))
    }

    fn decide(&mut self, verdict: Verdict) {
        if let Some(conflict) = self.pending.pop_front() {
            self.verdicts.push((conflict.index, verdict));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(index: usize) -> Conflict {
        Conflict {
            index,
            existing: EntryKind::File,
            incoming: Some(EntryKind::File),
        }
    }

    fn folder_over_file(index: usize) -> Conflict {
        Conflict {
            index,
            existing: EntryKind::File,
            incoming: Some(EntryKind::Dir),
        }
    }

    fn queue(conflicts: Vec<Conflict>) -> ConflictQueue {
        ConflictQueue::new(conflicts.len() + 1, conflicts)
    }

    #[test]
    fn only_matching_kinds_can_be_replaced() {
        let kinds = [
            (EntryKind::File, Some(EntryKind::File), true),
            (EntryKind::Dir, Some(EntryKind::Dir), true),
            (EntryKind::File, Some(EntryKind::Dir), false),
            (EntryKind::Dir, Some(EntryKind::File), false),
            (EntryKind::File, None, true),
            (EntryKind::Dir, None, false),
            (EntryKind::Symlink, Some(EntryKind::File), false),
            (EntryKind::Other, Some(EntryKind::Other), false),
        ];
        for (existing, incoming, replaceable) in kinds {
            let conflict = Conflict {
                index: 0,
                existing,
                incoming,
            };
            assert_eq!(
                conflict.can_replace(),
                replaceable,
                "{existing:?} / {incoming:?}"
            );
        }
    }

    #[test]
    fn every_button_maps_to_its_verdict_and_only_the_all_buttons_store_one() {
        assert_eq!(answer_verdict(Answer::Replace), (Verdict::Replace, None));
        assert_eq!(answer_verdict(Answer::Rename), (Verdict::Rename, None));
        assert_eq!(answer_verdict(Answer::Cancel), (Verdict::Skip, None));
        assert_eq!(
            answer_verdict(Answer::ReplaceAll),
            (Verdict::Replace, Some(ApplyAll::Replace))
        );
        assert_eq!(
            answer_verdict(Answer::RenameAll),
            (Verdict::Rename, Some(ApplyAll::Rename))
        );
        assert_eq!(
            answer_verdict(Answer::CancelAll),
            (Verdict::Skip, Some(ApplyAll::Cancel))
        );
    }

    #[test]
    fn a_stored_answer_decides_for_the_next_conflict_unless_replace_cannot_apply() {
        assert_eq!(policy_verdict(None, &file(0)), None);
        assert_eq!(
            policy_verdict(Some(ApplyAll::Rename), &file(0)),
            Some(Verdict::Rename)
        );
        assert_eq!(
            policy_verdict(Some(ApplyAll::Rename), &folder_over_file(0)),
            Some(Verdict::Rename)
        );
        assert_eq!(
            policy_verdict(Some(ApplyAll::Cancel), &folder_over_file(0)),
            Some(Verdict::Skip)
        );
        assert_eq!(
            policy_verdict(Some(ApplyAll::Replace), &file(0)),
            Some(Verdict::Replace)
        );
        assert_eq!(
            policy_verdict(Some(ApplyAll::Replace), &folder_over_file(0)),
            None,
            "a mismatch is asked, never replaced"
        );
    }

    #[test]
    fn conflicts_are_asked_in_order_and_the_all_buttons_vanish_on_the_last() {
        let mut queue = queue(vec![file(1), file(3), file(4)]);
        assert_eq!(queue.current().map(|c| c.index), Some(1));
        assert!(queue.offers_all());

        assert_eq!(queue.answer(Answer::Cancel), Progress::Ask);
        assert_eq!(queue.current().map(|c| c.index), Some(3));
        assert!(queue.offers_all());

        assert_eq!(queue.answer(Answer::Rename), Progress::Ask);
        assert_eq!(queue.current().map(|c| c.index), Some(4));
        assert!(!queue.offers_all(), "one conflict left");

        assert_eq!(
            queue.answer(Answer::Replace),
            Progress::Done(vec![
                (1, Verdict::Skip),
                (3, Verdict::Rename),
                (4, Verdict::Replace)
            ])
        );
        assert!(queue.current().is_none());
    }

    #[test]
    fn counts_cover_the_whole_action_not_the_conflicts_left() {
        let mut queue = ConflictQueue::new(7, vec![file(0), file(2), file(5)]);

        assert_eq!((queue.conflicts(), queue.total()), (3, 7));
        queue.answer(Answer::Cancel);
        assert_eq!((queue.conflicts(), queue.total()), (3, 7));
    }

    #[test]
    fn an_all_answer_applies_to_the_current_item_and_every_later_one() {
        for (answer, verdict) in [
            (Answer::ReplaceAll, Verdict::Replace),
            (Answer::RenameAll, Verdict::Rename),
            (Answer::CancelAll, Verdict::Skip),
        ] {
            let mut queue = queue(vec![file(0), file(1), file(2)]);
            assert_eq!(queue.answer(Answer::Rename), Progress::Ask);

            assert_eq!(
                queue.answer(answer),
                Progress::Done(vec![(0, Verdict::Rename), (1, verdict), (2, verdict)]),
                "{answer:?}"
            );
        }
    }

    #[test]
    fn replace_all_asks_the_mismatched_item_alone_and_keeps_applying_afterwards() {
        let mut queue = queue(vec![file(0), folder_over_file(1), file(2), file(3)]);

        assert_eq!(queue.answer(Answer::ReplaceAll), Progress::Ask);
        let current = queue.current().copied().expect("asked");
        assert_eq!(current.index, 1);
        assert!(!queue.offers_replace());
        assert!(queue.offers_all(), "two conflicts are still waiting");

        assert_eq!(
            queue.answer(Answer::Rename),
            Progress::Done(vec![
                (0, Verdict::Replace),
                (1, Verdict::Rename),
                (2, Verdict::Replace),
                (3, Verdict::Replace),
            ])
        );
    }

    #[test]
    fn answers_the_popup_could_not_have_sent_are_ignored() {
        let mut queue = queue(vec![folder_over_file(0), file(1)]);
        assert_eq!(queue.answer(Answer::Replace), Progress::Ask);
        assert_eq!(queue.answer(Answer::ReplaceAll), Progress::Ask);
        assert_eq!(queue.current().map(|c| c.index), Some(0), "nothing moved");

        assert_eq!(queue.answer(Answer::Rename), Progress::Ask);
        assert!(!queue.offers_all(), "the last conflict");
        for answer in [Answer::ReplaceAll, Answer::RenameAll, Answer::CancelAll] {
            assert_eq!(queue.answer(answer), Progress::Ask, "{answer:?}");
        }
        assert_eq!(
            queue.answer(Answer::Replace),
            Progress::Done(vec![(0, Verdict::Rename), (1, Verdict::Replace)])
        );
    }

    #[test]
    fn a_finished_queue_reports_nothing_twice() {
        let mut queue = queue(vec![file(0)]);
        assert_eq!(
            queue.answer(Answer::Cancel),
            Progress::Done(vec![(0, Verdict::Skip)])
        );

        assert_eq!(queue.answer(Answer::Cancel), Progress::Done(Vec::new()));
    }
}
