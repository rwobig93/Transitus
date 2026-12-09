//! The session tree as plain data: folders and sessions, their sort order, collapse state,
//! search filter, selection and the rules for drag and drop, delete and duplicate.
//!
//! Nothing here touches iced or the disk; [`super::repo`] persists what this module decides and
//! [`super::SessionTree`] draws it. The tree is *derived*: `Folder::parent` and `Session::folder`
//! are the source of truth, and [`TreeModel`] indexes them into sorted child lists. Because the
//! store can be edited from outside (scripts, another window), the indexing tolerates bad data
//! instead of trusting it:
//!
//! - a folder whose parent does not exist is shown at the top level;
//! - a folder cycle (`A` under `B` under `A`) is broken at one deterministic member, which is
//!   shown at the top level;
//! - a session whose folder does not exist is shown at the top level.
//!
//! A session without a folder (`Session::folder` is `None`) lives at the top level by design.
//!
//! Sorting is folders first, then sessions. Within each group an explicit `order` comes first
//! (lower first), then the siblings without one, each by case-insensitive name and then by id,
//! so the order is total and does not depend on the order the store lists files. A drop on a row
//! changes the parent only; a drop above or below a row also places the node among its new
//! siblings, and [`TreeModel::move_within_parent`] swaps it with a neighbour.
//!
//! # Cost
//!
//! Every operation that reads the whole tree (indexing, [`TreeModel::rows`]) is O(n log n) or
//! better and uses explicit stacks rather than recursion, so a very deep or very wide tree
//! cannot overflow the stack or go quadratic. The filter marks each matching session's
//! ancestors once and stops at the first ancestor already marked.
//!
//! Test builds count those steps (see [`work`]) so the cost claim is checked on operation
//! counts, which a loaded machine cannot disturb, rather than on wall-clock time.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use transitus_core::model::{Folder, FolderId, ProtocolConfig, Session, SessionId};
use transitus_script::api::Event;

use crate::dialogs::session_editor::SessionInfo;
use crate::strings;

use super::glob::Needle;
use super::quick_connect::QuickProtocol;

/// Counts the unit steps of indexing and filtering (comparisons, matches, node visits, parent
/// hops) in test builds; compiles to nothing otherwise.
mod work {
    #[cfg(test)]
    thread_local! {
        static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// Records one unit step.
    #[inline(always)]
    pub(super) fn step() {
        #[cfg(test)]
        STEPS.with(|steps| steps.set(steps.get() + 1));
    }

    /// Returns the steps recorded on this thread since the last call and resets the count.
    #[cfg(test)]
    pub(super) fn take() -> u64 {
        STEPS.with(|steps| steps.replace(0))
    }
}

/// The longest name, in characters, that the UI accepts for a folder or session.
pub const MAX_NAME_CHARS: usize = 128;

/// One node of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeId {
    Folder(FolderId),
    Session(SessionId),
}

/// One change to the stored entities, applied to the model in a batch by
/// [`TreeModel::apply`].
#[derive(Clone, Debug, PartialEq)]
#[allow(
    clippy::large_enum_variant,
    reason = "short-lived batches; boxing every session adds an allocation per change"
)]
pub enum Change {
    Folder(Folder),
    FolderRemoved(FolderId),
    Session(Session),
    SessionRemoved(SessionId),
}

/// One visible line of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub node: NodeId,
    /// Nesting level, 0 at the top.
    pub depth: usize,
    /// For a folder: whether its children are listed below it. Always `false` for a session.
    pub expanded: bool,
    /// For a folder: whether it has anything to expand.
    pub has_children: bool,
}

#[derive(Clone)]
struct FolderEntry {
    folder: Folder,
    name_lc: String,
    /// The parent after repairing missing parents and cycles; `None` means top level.
    parent: Option<FolderId>,
}

#[derive(Clone)]
struct SessionEntry {
    session: Session,
    name_lc: String,
    host_lc: String,
    tags_lc: Vec<String>,
}

impl SessionEntry {
    fn new(session: Session) -> Self {
        Self {
            name_lc: session.name.to_lowercase(),
            host_lc: host_of(&session).to_lowercase(),
            tags_lc: session.tags.iter().map(|tag| tag.to_lowercase()).collect(),
            session,
        }
    }

    /// How well the session matches `needle`; `None` when it does not. A pattern is tested
    /// against the name, then the host, then the tags; it ranks as `Name` when it fits the whole
    /// name and as `InName` when it fits part of it.
    fn rank(&self, needle: &Needle) -> Option<MatchRank> {
        work::step();
        match needle {
            Needle::Plain(text) => {
                if self.name_lc == *text {
                    Some(MatchRank::Name)
                } else if self.name_lc.starts_with(text.as_str()) {
                    Some(MatchRank::NamePrefix)
                } else if self.name_lc.contains(text.as_str()) {
                    Some(MatchRank::InName)
                } else if self.host_lc.contains(text.as_str()) {
                    Some(MatchRank::InHost)
                } else if self.tags_lc.iter().any(|tag| tag.contains(text.as_str())) {
                    Some(MatchRank::InTag)
                } else {
                    None
                }
            }
            Needle::Glob(_) => {
                if needle.is_whole_match(&self.name_lc) {
                    Some(MatchRank::Name)
                } else if needle.is_match(&self.name_lc) {
                    Some(MatchRank::InName)
                } else if needle.is_match(&self.host_lc) {
                    Some(MatchRank::InHost)
                } else if self.tags_lc.iter().any(|tag| needle.is_match(tag)) {
                    Some(MatchRank::InTag)
                } else {
                    None
                }
            }
        }
    }

    fn matches(&self, needle: &Needle) -> bool {
        self.rank(needle).is_some()
    }
}

/// Why a session matches a search, best first. The filter shows every rank; the connect bar
/// lists them in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MatchRank {
    Name,
    NamePrefix,
    InName,
    InHost,
    InTag,
}

#[derive(Clone, Default)]
struct Children {
    folders: Vec<FolderId>,
    sessions: Vec<SessionId>,
}

/// A saved session as a connect bar match shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectMatch {
    pub id: SessionId,
    pub name: String,
    pub host: String,
    /// The protocol label the Sessions panel shows.
    pub protocol: &'static str,
    /// The name of the session's direct parent folder; `None` is top level.
    pub parent: Option<String>,
}

/// The address a session connects to: the host, the device path for a serial session, or
/// `localhost` for a local shell.
pub fn host_of(session: &Session) -> &str {
    match &session.protocol {
        ProtocolConfig::Serial(config) => &config.port,
        ProtocolConfig::LocalShell(_) => ProtocolConfig::LOCAL_SHELL_TARGET,
        protocol => protocol.endpoint().map_or("", |(host, _)| host),
    }
}

/// Where a dragged node is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DropTarget {
    /// The top level, outside any folder.
    TopLevel,
    /// On a folder: into it. On a session: next to it, into its folder.
    Node(NodeId),
    /// Just above a row: among its siblings, in front of it.
    Before(NodeId),
    /// Just below a row: among its siblings, behind it.
    After(NodeId),
}

impl DropTarget {
    /// The target for a pointer `fraction` (0 top, 1 bottom) of the way down the row of `node`.
    /// A session's top half is before it and its bottom half after it. A folder's middle is
    /// into it; its top quarter is before it and its bottom quarter after it, except while it
    /// is open with content below it, where the bottom quarter stays into it.
    pub fn in_row(node: NodeId, fraction: f32, open_folder: bool) -> Self {
        match node {
            NodeId::Session(_) if fraction < 0.5 => Self::Before(node),
            NodeId::Session(_) => Self::After(node),
            NodeId::Folder(_) if fraction < 0.25 => Self::Before(node),
            NodeId::Folder(_) if fraction >= 0.75 && !open_folder => Self::After(node),
            NodeId::Folder(_) => Self::Node(node),
        }
    }

    /// The row this target is on, none for the top level.
    pub fn row(self) -> Option<NodeId> {
        match self {
            Self::TopLevel => None,
            Self::Node(node) | Self::Before(node) | Self::After(node) => Some(node),
        }
    }
}

/// A validated move: `node` gets `to` as its new folder (or parent folder; `None` is top level)
/// and the sibling orders in `orders` (empty when the drop does not place it among them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovePlan {
    pub node: NodeId,
    pub to: Option<FolderId>,
    /// Whether the folder or parent of `node` changes, as opposed to only its place.
    pub reparent: bool,
    pub orders: Vec<OrderChange>,
}

/// Several nodes dropped on one target, worked out together so the store takes the sibling
/// orders in one write: `orders` holds, for every node whose order changes, the order the model
/// first saw and the one it ends with.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MoveBatch {
    /// The nodes that move, in the order they were placed.
    pub moved: Vec<NodeId>,
    /// The folder the nodes go into (`None` is the top level), set once something moves.
    pub to: Option<FolderId>,
    /// The nodes whose folder or parent changes, with the new one.
    pub reparents: Vec<(NodeId, Option<FolderId>)>,
    pub orders: Vec<OrderChange>,
    /// Why the last refused node was refused; an item that is there already is not a refusal.
    pub refused: Option<MoveError>,
}

impl MoveBatch {
    fn record(&mut self, plan: &MovePlan) {
        self.moved.push(plan.node);
        self.to = plan.to;
        if plan.reparent {
            self.reparents.push((plan.node, plan.to));
        }
        for change in &plan.orders {
            match self
                .orders
                .iter_mut()
                .find(|known| known.node == change.node)
            {
                Some(known) => known.to = change.to,
                None => self.orders.push(*change),
            }
        }
    }
}

/// Which way a node moves among its siblings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Up,
    Down,
}

/// A new explicit `order` for one node. `from` is the order the model saw, so the store can
/// refuse the write when the stored one is no longer that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderChange {
    pub node: NodeId,
    pub from: Option<u32>,
    pub to: u32,
}

/// Why a drop is not allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveError {
    /// The dragged node or the target no longer exists.
    Unknown,
    /// A folder cannot be dropped on itself.
    IntoSelf,
    /// A folder cannot be dropped into one of its own descendants.
    IntoDescendant,
    /// The node is already there, so there is nothing to do.
    AlreadyThere,
    /// The destination already holds a node of the same kind with this name, ignoring case.
    NameTaken,
}

/// Everything a delete removes, so the confirmation can say what it will do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeletePlan {
    /// Every session to delete: the selected ones plus those inside deleted folders.
    pub sessions: Vec<SessionId>,
    /// Every folder to delete, each listed before its own parent.
    pub folders: Vec<FolderId>,
}

impl DeletePlan {
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty() && self.folders.is_empty()
    }
}

/// New entities that copy a session or a folder subtree, ready to be saved.
#[derive(Clone, Debug, PartialEq)]
pub struct DuplicatePlan {
    /// Copied folders, each listed after its own parent.
    pub folders: Vec<Folder>,
    pub sessions: Vec<Session>,
    /// The copy of the node that was duplicated.
    pub root: NodeId,
}

/// A "move to folder" question for the folder picker: what moves and where it may go. The answer
/// comes back as [`super::Message::MoveTo`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoveRequest {
    nodes: Vec<NodeId>,
    folders: Vec<(FolderId, String)>,
    here: Option<Option<FolderId>>,
    subject: String,
}

impl MoveRequest {
    /// What is being moved, in words.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The folders the nodes may go into with their paths (`A / B`), sorted by path. A folder
    /// being moved and the folders below it are not offered.
    pub fn folders(&self) -> &[(FolderId, String)] {
        &self.folders
    }

    /// Where every node already is, when they all share one place (`Some(None)` is the top
    /// level).
    pub fn here(&self) -> Option<Option<FolderId>> {
        self.here
    }

    pub fn into_nodes(self) -> Vec<NodeId> {
        self.nodes
    }
}

/// Why a name typed by the user is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameError {
    Empty,
    TooLong,
    ControlCharacter,
}

/// Trims `raw` and checks it can name a folder or session.
pub fn validate_name(raw: &str) -> Result<String, NameError> {
    let name = raw.trim();
    if name.is_empty() {
        Err(NameError::Empty)
    } else if name.chars().count() > MAX_NAME_CHARS {
        Err(NameError::TooLong)
    } else if name.chars().any(char::is_control) {
        Err(NameError::ControlCharacter)
    } else {
        Ok(name.to_owned())
    }
}

/// The folders and sessions, their derived tree, and the view state that shapes the rows
/// (collapsed folders, the search filter).
#[derive(Clone, Default)]
pub struct TreeModel {
    folders: HashMap<FolderId, FolderEntry>,
    sessions: HashMap<SessionId, SessionEntry>,
    children: HashMap<Option<FolderId>, Children>,
    collapsed: HashSet<FolderId>,
    /// The search text; empty means no filter.
    needle: Needle,
}

impl TreeModel {
    /// Replaces everything with the given entities.
    pub fn replace_all(
        &mut self,
        folders: impl IntoIterator<Item = Folder>,
        sessions: impl IntoIterator<Item = Session>,
    ) {
        self.folders = folders
            .into_iter()
            .map(|folder| (folder.id, folder_entry(folder)))
            .collect();
        self.sessions = sessions
            .into_iter()
            .map(|session| (session.id, SessionEntry::new(session)))
            .collect();
        self.reindex();
    }

    /// Applies a batch of changes and rebuilds the index once.
    pub fn apply(&mut self, changes: impl IntoIterator<Item = Change>) {
        for change in changes {
            match change {
                Change::Folder(folder) => {
                    self.folders.insert(folder.id, folder_entry(folder));
                }
                Change::FolderRemoved(id) => {
                    self.folders.remove(&id);
                    self.collapsed.remove(&id);
                }
                Change::Session(session) => {
                    self.sessions.insert(session.id, SessionEntry::new(session));
                }
                Change::SessionRemoved(id) => {
                    self.sessions.remove(&id);
                }
            }
        }
        self.reindex();
    }

    /// The automation event for `change` if applied now: a new entity is created, a known one
    /// updated only when its value differs (a touched file reports nothing), and a removal of an
    /// unknown entity nothing.
    pub fn event_for(&self, change: &Change) -> Option<Event> {
        match change {
            Change::Folder(folder) => match self.folder(folder.id) {
                None => Some(Event::FolderCreated { folder: folder.id }),
                Some(known) if known != folder => Some(Event::FolderUpdated { folder: folder.id }),
                Some(_) => None,
            },
            Change::Session(session) => match self.session(session.id) {
                None => Some(Event::SessionCreated {
                    session: session.id,
                }),
                Some(known) if known != session => Some(Event::SessionUpdated {
                    session: session.id,
                }),
                Some(_) => None,
            },
            Change::FolderRemoved(id) => self
                .folders
                .contains_key(id)
                .then_some(Event::FolderDeleted { folder: *id }),
            Change::SessionRemoved(id) => self
                .sessions
                .contains_key(id)
                .then_some(Event::SessionDeleted { session: *id }),
        }
    }

    pub fn folder(&self, id: FolderId) -> Option<&Folder> {
        self.folders.get(&id).map(|entry| &entry.folder)
    }

    pub fn session(&self, id: SessionId) -> Option<&Session> {
        self.sessions.get(&id).map(|entry| &entry.session)
    }

    /// Every session as the session editor's jump host picker lists it, in no set order.
    pub fn session_index(&self) -> Vec<SessionInfo> {
        self.sessions
            .values()
            .map(|entry| SessionInfo::of(&entry.session))
            .collect()
    }

    /// The sessions matching `text` (trimmed, case-insensitive, by the filter's rule), best
    /// first: the exact name, a name that starts with it, a name that contains it, then the
    /// host, then a tag; within each, by name and then id. At most `limit`. The folder name and the
    /// protocol are shown, not matched; a leading `protocol>` is dropped from `text`, and `*` and
    /// `?` make it a pattern for the whole field.
    pub fn ranked_sessions(&self, text: &str, limit: usize) -> Vec<ConnectMatch> {
        let text = match QuickProtocol::from_prefix(text) {
            Some(_) => text.split_once('>').map_or(text, |(_, rest)| rest),
            None => text,
        };
        let needle = Needle::parse(text);
        if needle.is_empty() {
            return Vec::new();
        }
        let mut ranked: Vec<_> = self
            .sessions
            .values()
            .filter_map(|entry| Some((entry.rank(&needle)?, entry)))
            .collect();
        ranked.sort_unstable_by(|(rank_a, a), (rank_b, b)| {
            rank_a
                .cmp(rank_b)
                .then_with(|| a.name_lc.cmp(&b.name_lc))
                .then_with(|| a.session.id.0.cmp(&b.session.id.0))
        });
        ranked
            .into_iter()
            .take(limit)
            .map(|(_, entry)| self.connect_match(&entry.session))
            .collect()
    }

    fn connect_match(&self, session: &Session) -> ConnectMatch {
        let parent = self
            .parent_of(NodeId::Session(session.id))
            .and_then(|id| self.folder(id))
            .map(|folder| folder.name.clone());
        ConnectMatch {
            id: session.id,
            name: session.name.clone(),
            host: host_of(session).to_owned(),
            protocol: strings::protocol_tag(&session.protocol),
            parent,
        }
    }

    pub fn contains(&self, node: NodeId) -> bool {
        match node {
            NodeId::Folder(id) => self.folders.contains_key(&id),
            NodeId::Session(id) => self.sessions.contains_key(&id),
        }
    }

    /// The name shown for `node`.
    pub fn name_of(&self, node: NodeId) -> Option<&str> {
        match node {
            NodeId::Folder(id) => self.folder(id).map(|folder| folder.name.as_str()),
            NodeId::Session(id) => self.session(id).map(|session| session.name.as_str()),
        }
    }

    /// The folder a node sits in, after repairing broken data; `None` is top level.
    pub fn parent_of(&self, node: NodeId) -> Option<FolderId> {
        match node {
            NodeId::Folder(id) => self.folders.get(&id).and_then(|entry| entry.parent),
            NodeId::Session(id) => self
                .sessions
                .get(&id)
                .and_then(|entry| entry.session.folder)
                .filter(|folder| self.folders.contains_key(folder)),
        }
    }

    /// Whether `node` has a sibling of its own kind above (`Up`) or below (`Down`) it.
    pub fn can_move(&self, node: NodeId, direction: Direction) -> bool {
        let Some(children) = self.children.get(&self.parent_of(node)) else {
            return false;
        };
        let (index, total) = match node {
            NodeId::Folder(id) => (
                children.folders.iter().position(|f| *f == id),
                children.folders.len(),
            ),
            NodeId::Session(id) => (
                children.sessions.iter().position(|s| *s == id),
                children.sessions.len(),
            ),
        };
        match (index, direction) {
            (Some(index), Direction::Up) => index > 0,
            (Some(index), Direction::Down) => index + 1 < total,
            (None, _) => false,
        }
    }

    /// The orders to store so `node` swaps places with its neighbour in `direction`. Every
    /// sibling of the same kind is numbered `0..n` in the new display order, and only those
    /// whose stored order differs are returned: two once the siblings are numbered, all of them
    /// the first time (or after a script left gaps or ties). Folders and sessions are ordered
    /// apart, so a session never moves above a folder. Empty at either end.
    pub fn move_within_parent(&self, node: NodeId, direction: Direction) -> Vec<OrderChange> {
        if !self.can_move(node, direction) {
            return Vec::new();
        }
        let mut siblings = self.kind_siblings(self.parent_of(node), node);
        let Some(index) = siblings.iter().position(|sibling| *sibling == node) else {
            return Vec::new();
        };
        match direction {
            Direction::Up => siblings.swap(index, index - 1),
            Direction::Down => siblings.swap(index, index + 1),
        }
        self.numbered(&siblings)
    }

    /// The children of `parent` of the same kind as `like` (folders or sessions), in display
    /// order.
    fn kind_siblings(&self, parent: Option<FolderId>, like: NodeId) -> Vec<NodeId> {
        let Some(children) = self.children.get(&parent) else {
            return Vec::new();
        };
        match like {
            NodeId::Folder(_) => children
                .folders
                .iter()
                .copied()
                .map(NodeId::Folder)
                .collect(),
            NodeId::Session(_) => children
                .sessions
                .iter()
                .copied()
                .map(NodeId::Session)
                .collect(),
        }
    }

    /// The orders that number `siblings` `0..n` in this sequence, only for those whose stored
    /// order differs.
    fn numbered(&self, siblings: &[NodeId]) -> Vec<OrderChange> {
        siblings
            .iter()
            .enumerate()
            .filter_map(|(position, sibling)| {
                let to = u32::try_from(position).ok()?;
                let from = self.order_of(*sibling);
                (from != Some(to)).then_some(OrderChange {
                    node: *sibling,
                    from,
                    to,
                })
            })
            .collect()
    }

    /// The siblings of `source`'s kind under `to` after `source` is dropped just before or after
    /// `anchor`. Folders list above sessions, so a node dropped next to the other kind goes to
    /// the edge of its own kind that is nearest: a session to the top of the sessions, a folder
    /// to the bottom of the folders.
    fn placed(
        &self,
        source: NodeId,
        to: Option<FolderId>,
        anchor: NodeId,
        after: bool,
    ) -> Vec<NodeId> {
        let mut siblings = self.kind_siblings(to, source);
        siblings.retain(|sibling| *sibling != source);
        let index = match (source, anchor) {
            (NodeId::Folder(_), NodeId::Folder(_)) | (NodeId::Session(_), NodeId::Session(_)) => {
                siblings
                    .iter()
                    .position(|sibling| *sibling == anchor)
                    .map_or(siblings.len(), |at| at + usize::from(after))
            }
            (NodeId::Session(_), NodeId::Folder(_)) => 0,
            (NodeId::Folder(_), NodeId::Session(_)) => siblings.len(),
        };
        siblings.insert(index, source);
        siblings
    }

    fn order_of(&self, node: NodeId) -> Option<u32> {
        match node {
            NodeId::Folder(id) => self.folders.get(&id).and_then(|e| e.folder.order),
            NodeId::Session(id) => self.sessions.get(&id).and_then(|e| e.session.order),
        }
    }

    /// Sets the search text. Matching is a case-insensitive substring test against a session's
    /// name, host (the device path for serial) and tags, and against a folder's name: a folder
    /// that matches shows with everything below it. With `*` or `?` in the text it is a pattern
    /// for the whole name, host or tag instead.
    pub fn set_filter(&mut self, text: &str) {
        self.needle = Needle::parse(text);
    }

    pub fn is_filtering(&self) -> bool {
        !self.needle.is_empty()
    }

    pub fn is_collapsed(&self, folder: FolderId) -> bool {
        self.collapsed.contains(&folder)
    }

    /// Flips a folder's collapsed state. Has no visible effect while a filter is set, because a
    /// filter expands the path to every match.
    pub fn toggle_collapsed(&mut self, folder: FolderId) {
        if !self.collapsed.remove(&folder) {
            self.collapsed.insert(folder);
        }
    }

    /// The closed folders that still exist.
    pub fn collapsed_folders(&self) -> HashSet<FolderId> {
        self.collapsed
            .iter()
            .copied()
            .filter(|id| self.folders.contains_key(id))
            .collect()
    }

    /// Closes exactly the given folders that exist, as saved by an earlier run.
    pub fn restore_collapsed(&mut self, folders: impl IntoIterator<Item = FolderId>) {
        self.collapsed = folders
            .into_iter()
            .filter(|id| self.folders.contains_key(id))
            .collect();
    }

    pub fn expand_all(&mut self) {
        self.collapsed.clear();
    }

    /// Collapses every folder that has something in it.
    pub fn collapse_all(&mut self) {
        self.collapsed = self
            .children
            .iter()
            .filter_map(|(parent, children)| {
                let has_children = !children.folders.is_empty() || !children.sessions.is_empty();
                parent.filter(|_| has_children)
            })
            .collect();
    }

    /// Opens `folder` and every folder below it.
    pub fn expand_subtree(&mut self, folder: FolderId) {
        for id in self.subtree(folder) {
            self.collapsed.remove(&id);
        }
    }

    /// Closes `folder` and every folder below it that has something in it.
    pub fn collapse_subtree(&mut self, folder: FolderId) {
        let closing: Vec<FolderId> = self
            .subtree(folder)
            .into_iter()
            .filter(|id| {
                self.children
                    .get(&Some(*id))
                    .is_some_and(|c| !c.folders.is_empty() || !c.sessions.is_empty())
            })
            .collect();
        self.collapsed.extend(closing);
    }

    /// `root` and every folder below it. Empty when `root` does not exist.
    fn subtree(&self, root: FolderId) -> Vec<FolderId> {
        let mut folders = Vec::new();
        let mut stack = vec![root];
        while let Some(folder) = stack.pop() {
            if !self.folders.contains_key(&folder) {
                continue;
            }
            folders.push(folder);
            if let Some(children) = self.children.get(&Some(folder)) {
                stack.extend(children.folders.iter().copied());
            }
        }
        folders
    }

    /// Every session in `folder` and the folders below it, in display order, whether or not the
    /// folders are collapsed. Empty when `folder` does not exist.
    pub fn sessions_under(&self, folder: FolderId) -> Vec<SessionId> {
        if !self.folders.contains_key(&folder) {
            return Vec::new();
        }
        let mut sessions = Vec::new();
        let mut stack = Vec::new();
        self.push_children(&mut stack, Some(folder), 0);
        while let Some((node, _)) = stack.pop() {
            match node {
                NodeId::Session(id) => sessions.push(id),
                NodeId::Folder(id) if self.folders.contains_key(&id) => {
                    self.push_children(&mut stack, Some(id), 0);
                }
                NodeId::Folder(_) => {}
            }
        }
        sessions
    }

    /// The sessions a bulk edit of `nodes` covers: the sessions among them and every session
    /// below the folders among them, each once, in tree order (collapsed folders included).
    pub fn bulk_targets(&self, nodes: &[NodeId]) -> BulkTargets {
        let mut wanted: HashSet<SessionId> = HashSet::new();
        let mut folders = 0;
        for node in nodes {
            match *node {
                NodeId::Session(id) if self.sessions.contains_key(&id) => {
                    wanted.insert(id);
                }
                NodeId::Folder(id) if self.folders.contains_key(&id) => {
                    folders += 1;
                    wanted.extend(self.sessions_under(id));
                }
                _ => {}
            }
        }
        let mut sessions = Vec::with_capacity(wanted.len());
        let mut stack = Vec::new();
        self.push_children(&mut stack, None, 0);
        while let Some((node, _)) = stack.pop() {
            match node {
                NodeId::Session(id) if wanted.contains(&id) => sessions.push(id),
                NodeId::Folder(id) => self.push_children(&mut stack, Some(id), 0),
                NodeId::Session(_) => {}
            }
        }
        BulkTargets { sessions, folders }
    }

    /// The sessions placed directly in `folder`, in display order. Empty when `folder` does not
    /// exist.
    pub fn direct_sessions(&self, folder: FolderId) -> Vec<SessionId> {
        let mut sessions = self.sessions_under(folder);
        sessions.retain(|id| self.parent_of(NodeId::Session(*id)) == Some(folder));
        sessions
    }

    /// The visible lines in display order.
    ///
    /// Without a filter this is the whole tree minus the contents of collapsed folders. With a
    /// filter it is the matching sessions, the folders whose name matches with everything below
    /// them, and the folders on the way to a match, all expanded.
    pub fn rows(&self) -> Vec<Row> {
        let filtering = self.is_filtering();
        let matching: HashSet<SessionId> = if filtering {
            self.sessions
                .iter()
                .filter(|(_, entry)| entry.matches(&self.needle))
                .map(|(id, _)| *id)
                .collect()
        } else {
            HashSet::new()
        };
        let named: HashSet<FolderId> = if filtering {
            self.folders
                .iter()
                .filter(|(_, entry)| self.needle.is_match(&entry.name_lc))
                .map(|(id, _)| *id)
                .collect()
        } else {
            HashSet::new()
        };
        // Folders with a match somewhere below them or by their own name. Walking up stops at the
        // first folder already marked, so each folder is visited once however many matches it has.
        let mut on_path: HashSet<FolderId> = HashSet::new();
        if filtering {
            let starts = matching
                .iter()
                .map(|id| self.parent_of(NodeId::Session(*id)))
                .chain(named.iter().map(|id| Some(*id)));
            for start in starts {
                let mut current = start;
                while let Some(folder) = current {
                    work::step();
                    if !on_path.insert(folder) {
                        break;
                    }
                    current = self.folders.get(&folder).and_then(|entry| entry.parent);
                }
            }
        }

        // Each entry says whether a folder above it matched by name, which shows it whatever it
        // is called.
        let mut rows = Vec::new();
        let mut stack: Vec<(NodeId, usize, bool)> = Vec::new();
        stack.extend(self.children_reversed(None).map(|node| (node, 0, false)));
        while let Some((node, depth, inherited)) = stack.pop() {
            work::step();
            match node {
                NodeId::Session(id) => {
                    if !filtering || inherited || matching.contains(&id) {
                        rows.push(Row {
                            node,
                            depth,
                            expanded: false,
                            has_children: false,
                        });
                    }
                }
                NodeId::Folder(id) => {
                    if !self.folders.contains_key(&id)
                        || filtering && !inherited && !on_path.contains(&id)
                    {
                        continue;
                    }
                    let has_children = self
                        .children
                        .get(&Some(id))
                        .is_some_and(|c| !c.folders.is_empty() || !c.sessions.is_empty());
                    let expanded = has_children && (filtering || !self.collapsed.contains(&id));
                    rows.push(Row {
                        node,
                        depth,
                        expanded,
                        has_children,
                    });
                    if expanded {
                        let inherited = inherited || named.contains(&id);
                        stack.extend(
                            self.children_reversed(Some(id))
                                .map(|child| (child, depth + 1, inherited)),
                        );
                    }
                }
            }
        }
        rows
    }

    /// Pushes a folder's children so they pop in display order (folders, then sessions).
    fn push_children(
        &self,
        stack: &mut Vec<(NodeId, usize)>,
        parent: Option<FolderId>,
        depth: usize,
    ) {
        stack.extend(self.children_reversed(parent).map(|node| (node, depth)));
    }

    /// A folder's children in the order they are pushed on a stack so they pop in display order.
    fn children_reversed(&self, parent: Option<FolderId>) -> impl Iterator<Item = NodeId> + '_ {
        self.children.get(&parent).into_iter().flat_map(|children| {
            let sessions = children
                .sessions
                .iter()
                .rev()
                .map(|id| NodeId::Session(*id));
            let folders = children.folders.iter().rev().map(|id| NodeId::Folder(*id));
            sessions.chain(folders)
        })
    }

    /// Checks a drop and says what it would change.
    pub fn resolve_move(&self, source: NodeId, target: DropTarget) -> Result<MovePlan, MoveError> {
        if !self.contains(source) {
            return Err(MoveError::Unknown);
        }
        let to = self.drop_parent(target)?;
        let reparent = match source {
            NodeId::Session(id) => {
                // The stored folder, not the repaired one: a session whose folder is gone shows
                // at the top level, and dropping it there clears the dangling reference.
                self.sessions
                    .get(&id)
                    .is_some_and(|entry| entry.session.folder != to)
            }
            NodeId::Folder(id) => {
                if let Some(destination) = to {
                    if destination == id {
                        return Err(MoveError::IntoSelf);
                    }
                    if self.is_within(destination, id) {
                        return Err(MoveError::IntoDescendant);
                    }
                }
                self.parent_of(source) != to
            }
        };
        if reparent
            && self
                .name_of(source)
                .is_some_and(|name| self.name_taken(to, source, name))
        {
            return Err(MoveError::NameTaken);
        }
        let (anchor, after) = match target {
            DropTarget::Before(anchor) => (Some(anchor), false),
            DropTarget::After(anchor) => (Some(anchor), true),
            DropTarget::TopLevel | DropTarget::Node(_) => (None, false),
        };
        let Some(anchor) = anchor else {
            return if reparent {
                Ok(MovePlan {
                    node: source,
                    to,
                    reparent,
                    orders: Vec::new(),
                })
            } else {
                Err(MoveError::AlreadyThere)
            };
        };
        if anchor == source {
            return Err(MoveError::AlreadyThere);
        }
        let placed = self.placed(source, to, anchor, after);
        if !reparent && placed == self.kind_siblings(to, source) {
            return Err(MoveError::AlreadyThere);
        }
        Ok(MovePlan {
            node: source,
            to,
            reparent,
            orders: self.numbered(&placed),
        })
    }

    /// Checks dropping every node of `nodes` on `target`, each placed against the tree as the
    /// moves before it leave it. Below a row they are placed last first, so they keep their
    /// relative order. A node that is there already is skipped; a refused one is reported in
    /// [`MoveBatch::refused`] and the others still move.
    pub fn resolve_moves(&self, nodes: &[NodeId], target: DropTarget) -> MoveBatch {
        let mut in_order = nodes.to_vec();
        if matches!(target, DropTarget::After(_)) {
            in_order.reverse();
        }
        let mut batch = MoveBatch::default();
        let mut scratch: Option<TreeModel> = None;
        for (index, node) in in_order.iter().enumerate() {
            match scratch.as_ref().unwrap_or(self).resolve_move(*node, target) {
                Ok(plan) => {
                    batch.record(&plan);
                    if index + 1 < in_order.len() {
                        scratch.get_or_insert_with(|| self.clone()).simulate(&plan);
                    }
                }
                Err(MoveError::AlreadyThere) => {}
                Err(error) => batch.refused = Some(error),
            }
        }
        batch.orders.retain(|change| change.from != Some(change.to));
        batch
    }

    /// Applies a validated move in memory, as the store would hold it afterwards.
    fn simulate(&mut self, plan: &MovePlan) {
        for change in &plan.orders {
            match change.node {
                NodeId::Folder(id) => {
                    if let Some(entry) = self.folders.get_mut(&id) {
                        entry.folder.order = Some(change.to);
                    }
                }
                NodeId::Session(id) => {
                    if let Some(entry) = self.sessions.get_mut(&id) {
                        entry.session.order = Some(change.to);
                    }
                }
            }
        }
        if plan.reparent {
            match plan.node {
                NodeId::Folder(id) => {
                    if let Some(entry) = self.folders.get_mut(&id) {
                        entry.folder.parent = plan.to;
                    }
                }
                NodeId::Session(id) => {
                    if let Some(entry) = self.sessions.get_mut(&id) {
                        entry.session.folder = plan.to;
                    }
                }
            }
        }
        self.reindex();
    }

    /// `nodes` without those that sit inside a folder that is in `nodes` too: moving the folder
    /// moves them.
    pub fn outermost(&self, nodes: &[NodeId]) -> Vec<NodeId> {
        let folders: HashSet<FolderId> = nodes
            .iter()
            .filter_map(|node| match node {
                NodeId::Folder(id) => Some(*id),
                NodeId::Session(_) => None,
            })
            .collect();
        nodes
            .iter()
            .copied()
            .filter(|node| {
                let mut parent = self.parent_of(*node);
                // The bound is a guard only: repaired parents never form a cycle.
                for _ in 0..=self.folders.len() {
                    match parent {
                        Some(folder) if folders.contains(&folder) => return false,
                        Some(folder) => parent = self.parent_of(NodeId::Folder(folder)),
                        None => break,
                    }
                }
                true
            })
            .collect()
    }

    /// The folder a node dropped (or pasted) on `target` goes into; `None` is the top level.
    pub fn drop_parent(&self, target: DropTarget) -> Result<Option<FolderId>, MoveError> {
        match target {
            DropTarget::TopLevel => Ok(None),
            DropTarget::Node(NodeId::Folder(id)) if self.folders.contains_key(&id) => Ok(Some(id)),
            DropTarget::Node(node @ NodeId::Session(_)) if self.contains(node) => {
                Ok(self.parent_of(node))
            }
            DropTarget::Before(node) | DropTarget::After(node) if self.contains(node) => {
                Ok(self.parent_of(node))
            }
            DropTarget::Node(_) | DropTarget::Before(_) | DropTarget::After(_) => {
                Err(MoveError::Unknown)
            }
        }
    }

    /// Whether `candidate` is `ancestor` or sits anywhere below it.
    fn is_within(&self, candidate: FolderId, ancestor: FolderId) -> bool {
        let mut current = Some(candidate);
        // The bound is a guard only: repaired parents never form a cycle.
        for _ in 0..=self.folders.len() {
            match current {
                Some(folder) if folder == ancestor => return true,
                Some(folder) => current = self.folders.get(&folder).and_then(|e| e.parent),
                None => return false,
            }
        }
        false
    }

    /// Everything deleting `nodes` removes: the nodes, and the whole content of every folder
    /// among them. Nodes that no longer exist are skipped.
    pub fn delete_plan(&self, nodes: &[NodeId]) -> DeletePlan {
        let mut folders: Vec<FolderId> = Vec::new();
        let mut seen_folders: HashSet<FolderId> = HashSet::new();
        let mut sessions: Vec<SessionId> = Vec::new();
        let mut seen_sessions: HashSet<SessionId> = HashSet::new();

        for node in nodes {
            match *node {
                NodeId::Session(id) => {
                    if self.sessions.contains_key(&id) && seen_sessions.insert(id) {
                        sessions.push(id);
                    }
                }
                NodeId::Folder(root) => {
                    let mut stack = vec![root];
                    while let Some(folder) = stack.pop() {
                        if !self.folders.contains_key(&folder) || !seen_folders.insert(folder) {
                            continue;
                        }
                        folders.push(folder);
                        if let Some(children) = self.children.get(&Some(folder)) {
                            stack.extend(children.folders.iter().copied());
                            for id in &children.sessions {
                                if seen_sessions.insert(*id) {
                                    sessions.push(*id);
                                }
                            }
                        }
                    }
                }
            }
        }
        // Parents were listed before their children; the delete wants children first.
        folders.reverse();
        DeletePlan { sessions, folders }
    }

    /// New entities that copy `node`; for a folder, its whole subtree. The copy of the node
    /// itself lands beside the original with a name no sibling has.
    pub fn duplicate_plan(&self, node: NodeId) -> Option<DuplicatePlan> {
        self.copy_plan(node, self.parent_of(node))
    }

    /// Like [`Self::duplicate_plan`], but the copy goes into `parent` (`None`: the top level). It
    /// keeps the original's name unless a sibling there already has it.
    pub fn copy_plan(&self, node: NodeId, parent: Option<FolderId>) -> Option<DuplicatePlan> {
        match node {
            NodeId::Session(id) => {
                let entry = self.sessions.get(&id)?;
                let taken = self.sibling_names(parent, false);
                let mut copy = entry.session.clone();
                copy.id = SessionId::random();
                copy.folder = parent;
                copy.name = copy_name_in(&taken, &entry.session.name);
                Some(DuplicatePlan {
                    folders: Vec::new(),
                    sessions: vec![copy.clone()],
                    root: NodeId::Session(copy.id),
                })
            }
            NodeId::Folder(id) => {
                let taken = self.sibling_names(parent, true);
                let mut new_ids: HashMap<FolderId, FolderId> = HashMap::new();
                let mut folders = Vec::new();
                let mut sessions = Vec::new();
                let mut stack = vec![id];
                while let Some(old_id) = stack.pop() {
                    let Some(entry) = self.folders.get(&old_id) else {
                        continue;
                    };
                    let new_id = FolderId::random();
                    new_ids.insert(old_id, new_id);
                    let mut copy = entry.folder.clone();
                    copy.id = new_id;
                    if old_id == id {
                        copy.parent = parent;
                        copy.name = copy_name_in(&taken, &entry.folder.name);
                    } else {
                        // The stack pops parents before their children, so this is present.
                        copy.parent = entry
                            .parent
                            .and_then(|parent| new_ids.get(&parent).copied());
                    }
                    folders.push(copy);
                    if let Some(children) = self.children.get(&Some(old_id)) {
                        stack.extend(children.folders.iter().copied());
                        for session_id in &children.sessions {
                            if let Some(session) = self.sessions.get(session_id) {
                                let mut copy = session.session.clone();
                                copy.id = SessionId::random();
                                copy.folder = Some(new_id);
                                sessions.push(copy);
                            }
                        }
                    }
                }
                Some(DuplicatePlan {
                    root: NodeId::Folder(new_ids.get(&id).copied()?),
                    folders,
                    sessions,
                })
            }
        }
    }

    /// The question "where should `nodes` go" for the folder picker.
    pub fn move_request(&self, nodes: Vec<NodeId>) -> MoveRequest {
        let moving: HashSet<FolderId> = nodes
            .iter()
            .filter_map(|node| match node {
                NodeId::Folder(id) => Some(*id),
                NodeId::Session(_) => None,
            })
            .flat_map(|id| self.subtree(id))
            .collect();
        let mut folders: Vec<(FolderId, String)> = self
            .folders
            .keys()
            .filter(|id| !moving.contains(id))
            .map(|id| (*id, self.path_of(*id)))
            .collect();
        folders.sort_by_cached_key(|(_, path)| path.to_lowercase());
        let mut parents = nodes.iter().map(|node| self.parent_of(*node));
        let here = parents
            .next()
            .filter(|first| parents.all(|parent| parent == *first));
        let name = match nodes.as_slice() {
            [only] => self.name_of(*only),
            _ => None,
        };
        MoveRequest {
            subject: strings::move_subject(name, nodes.len()),
            nodes,
            folders,
            here,
        }
    }

    /// The path of `folder` from the root, for example `/Lab/Core`.
    pub fn path_of(&self, folder: FolderId) -> String {
        let mut names = Vec::new();
        let mut current = Some(folder);
        // The repaired parents never form a cycle; the bound is a guard only.
        for _ in 0..=self.folders.len() {
            let Some(entry) = current.and_then(|id| self.folders.get(&id)) else {
                break;
            };
            names.push(entry.folder.name.as_str());
            current = entry.parent;
        }
        names.reverse();
        strings::folder_path(names)
    }

    /// A new folder under `parent` with a name no sibling folder has.
    pub fn new_folder(&self, parent: Option<FolderId>) -> Folder {
        let taken = self.sibling_names(parent, true);
        Folder {
            id: FolderId::random(),
            name: first_free(&taken, strings::new_folder_name),
            parent,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        }
    }

    /// The folder a new node should go into given the current selection: the selected folder,
    /// or the folder of the selected session; `None` when nothing (or several nodes) is
    /// selected.
    pub fn target_folder(&self, selection: &[NodeId]) -> Option<FolderId> {
        match selection {
            [NodeId::Folder(id)] if self.folders.contains_key(id) => Some(*id),
            [node @ NodeId::Session(_)] => self.parent_of(*node),
            _ => None,
        }
    }

    /// Whether a node of the same kind as `node`, other than `node`, holds `name` under `parent`,
    /// ignoring case.
    pub fn name_taken(&self, parent: Option<FolderId>, node: NodeId, name: &str) -> bool {
        let Some(children) = self.children.get(&parent) else {
            return false;
        };
        let name = name.to_lowercase();
        match node {
            NodeId::Folder(id) => children
                .folders
                .iter()
                .filter(|other| **other != id)
                .filter_map(|other| self.folders.get(other))
                .any(|entry| entry.name_lc == name),
            NodeId::Session(id) => children
                .sessions
                .iter()
                .filter(|other| **other != id)
                .filter_map(|other| self.sessions.get(other))
                .any(|entry| entry.name_lc == name),
        }
    }

    /// The lower-cased names of the folders (or sessions) under `parent`.
    fn sibling_names(&self, parent: Option<FolderId>, folders: bool) -> HashSet<&str> {
        let Some(children) = self.children.get(&parent) else {
            return HashSet::new();
        };
        if folders {
            children
                .folders
                .iter()
                .filter_map(|id| self.folders.get(id))
                .map(|entry| entry.name_lc.as_str())
                .collect()
        } else {
            children
                .sessions
                .iter()
                .filter_map(|id| self.sessions.get(id))
                .map(|entry| entry.name_lc.as_str())
                .collect()
        }
    }

    fn reindex(&mut self) {
        let parents: Vec<(FolderId, Option<FolderId>)> = self
            .folders
            .values()
            .map(|entry| {
                let parent = entry
                    .folder
                    .parent
                    .filter(|parent| self.folders.contains_key(parent));
                (entry.folder.id, parent)
            })
            .collect();
        for (id, parent) in parents {
            if let Some(entry) = self.folders.get_mut(&id) {
                entry.parent = parent;
            }
        }

        let mut children: HashMap<Option<FolderId>, Children> = HashMap::new();
        for entry in self.folders.values() {
            children
                .entry(entry.parent)
                .or_default()
                .folders
                .push(entry.folder.id);
        }
        for entry in self.sessions.values() {
            let folder = entry
                .session
                .folder
                .filter(|f| self.folders.contains_key(f));
            children
                .entry(folder)
                .or_default()
                .sessions
                .push(entry.session.id);
        }

        self.break_cycles(&mut children);

        for list in children.values_mut() {
            list.folders.sort_by(|a, b| {
                work::step();
                let (a, b) = (&self.folders[a], &self.folders[b]);
                (
                    a.folder.order.unwrap_or(u32::MAX),
                    &a.name_lc,
                    a.folder.id.0,
                )
                    .cmp(&(
                        b.folder.order.unwrap_or(u32::MAX),
                        &b.name_lc,
                        b.folder.id.0,
                    ))
            });
            list.sessions.sort_by(|a, b| {
                work::step();
                let (a, b) = (&self.sessions[a], &self.sessions[b]);
                (
                    a.session.order.unwrap_or(u32::MAX),
                    &a.name_lc,
                    a.session.id.0,
                )
                    .cmp(&(
                        b.session.order.unwrap_or(u32::MAX),
                        &b.name_lc,
                        b.session.id.0,
                    ))
            });
        }
        self.children = children;
    }

    /// Makes every folder reachable from the top level. A folder that is not reachable is in a
    /// cycle (or hangs off one); the alphabetically first such folder becomes a top-level
    /// folder, which opens the cycle.
    fn break_cycles(&mut self, children: &mut HashMap<Option<FolderId>, Children>) {
        let mut reachable: HashSet<FolderId> = HashSet::new();
        let roots = children
            .get(&None)
            .map(|c| c.folders.clone())
            .unwrap_or_default();
        mark_reachable(children, roots, &mut reachable);
        if reachable.len() == self.folders.len() {
            return;
        }

        let mut unreachable: Vec<FolderId> = self
            .folders
            .keys()
            .filter(|id| !reachable.contains(id))
            .copied()
            .collect();
        unreachable.sort_by(|a, b| {
            let (a, b) = (&self.folders[a], &self.folders[b]);
            (&a.name_lc, a.folder.id.0).cmp(&(&b.name_lc, b.folder.id.0))
        });
        for id in unreachable {
            if reachable.contains(&id) {
                continue;
            }
            let Some(entry) = self.folders.get_mut(&id) else {
                continue;
            };
            if let Some(old_parent) = entry.parent.take()
                && let Some(siblings) = children.get_mut(&Some(old_parent))
            {
                siblings.folders.retain(|f| *f != id);
            }
            children.entry(None).or_default().folders.push(id);
            mark_reachable(children, vec![id], &mut reachable);
        }
    }
}

fn mark_reachable(
    children: &HashMap<Option<FolderId>, Children>,
    mut stack: Vec<FolderId>,
    reachable: &mut HashSet<FolderId>,
) {
    while let Some(folder) = stack.pop() {
        work::step();
        if reachable.insert(folder)
            && let Some(below) = children.get(&Some(folder))
        {
            stack.extend(below.folders.iter().copied());
        }
    }
}

fn folder_entry(folder: Folder) -> FolderEntry {
    FolderEntry {
        name_lc: folder.name.to_lowercase(),
        parent: folder.parent,
        folder,
    }
}

/// The name a copy of `name` gets among siblings whose lower-cased names are `taken`: its own
/// name while free, else the first free `name (copy)`.
fn copy_name_in(taken: &HashSet<&str>, name: &str) -> String {
    if taken.contains(name.to_lowercase().as_str()) {
        first_free(taken, |n| strings::copy_name(name, n))
    } else {
        name.to_owned()
    }
}

/// The first name `make(1)`, `make(2)`, ... whose lower-cased form is not in `taken`.
fn first_free(taken: &HashSet<&str>, make: impl Fn(u32) -> String) -> String {
    (1..)
        .map(make)
        .find(|name| !taken.contains(name.to_lowercase().as_str()))
        .unwrap_or_default()
}

/// The sessions a bulk edit covers and how many selected folders they came from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BulkTargets {
    pub sessions: Vec<SessionId>,
    pub folders: usize,
}

/// The selected nodes. The selection only ever holds nodes that are visible: the panel calls
/// [`Selection::retain_visible`] whenever the rows change, so an action on "the selection" can
/// never reach a node the user cannot see (collapsed, filtered out or deleted).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    selected: HashSet<NodeId>,
    anchor: Option<NodeId>,
}

impl Selection {
    pub fn select_only(&mut self, node: NodeId) {
        self.selected.clear();
        self.selected.insert(node);
        self.anchor = Some(node);
    }

    /// Adds `node`, or removes it if it is already selected.
    pub fn toggle(&mut self, node: NodeId) {
        if !self.selected.remove(&node) {
            self.selected.insert(node);
        }
        self.anchor = Some(node);
    }

    /// Selects every row from the anchor to `node`. Without an anchor in `rows` this selects
    /// only `node`.
    pub fn extend_to(&mut self, node: NodeId, rows: &[Row]) {
        let position = |wanted: NodeId| rows.iter().position(|row| row.node == wanted);
        let (Some(anchor), Some(end)) = (self.anchor.and_then(position), position(node)) else {
            self.select_only(node);
            return;
        };
        let range = anchor.min(end)..=anchor.max(end);
        self.selected = rows[range].iter().map(|row| row.node).collect();
    }

    /// Makes `node` the anchor of the next range when there is none, without selecting it. The
    /// keyboard uses this so Shift+arrow ranges start at the current row.
    pub fn ensure_anchor(&mut self, node: NodeId) {
        self.anchor.get_or_insert(node);
    }

    /// Selects nothing and forgets the anchor.
    pub fn clear(&mut self) {
        self.selected.clear();
        self.anchor = None;
    }

    /// Selects exactly `nodes`; the last one is the anchor.
    pub fn select_all(&mut self, nodes: &[NodeId]) {
        self.selected = nodes.iter().copied().collect();
        self.anchor = nodes.last().copied();
    }

    pub fn contains(&self, node: NodeId) -> bool {
        self.selected.contains(&node)
    }

    pub fn len(&self) -> usize {
        self.selected.len()
    }

    /// Drops every selected node that is not one of `rows`.
    pub fn retain_visible(&mut self, rows: &[Row]) {
        let visible: HashSet<NodeId> = rows.iter().map(|row| row.node).collect();
        self.selected.retain(|node| visible.contains(node));
        if self.anchor.is_some_and(|anchor| !visible.contains(&anchor)) {
            self.anchor = None;
        }
    }

    /// The selected nodes in display order.
    pub fn ordered(&self, rows: &[Row]) -> Vec<NodeId> {
        rows.iter()
            .map(|row| row.node)
            .filter(|node| self.selected.contains(node))
            .collect()
    }

    /// What a bulk edit of the selection covers: the selected sessions plus every session below
    /// a selected folder, nested folders included.
    pub fn bulk_targets(&self, rows: &[Row], model: &TreeModel) -> BulkTargets {
        model.bulk_targets(&self.ordered(rows))
    }

    /// The selected sessions in display order.
    pub fn sessions(&self, rows: &[Row]) -> Vec<SessionId> {
        self.ordered(rows)
            .into_iter()
            .filter_map(|node| match node {
                NodeId::Session(id) => Some(id),
                NodeId::Folder(_) => None,
            })
            .collect()
    }
}

/// The rows to build for a scrolled list of fixed-height rows: those in view plus `overscan`
/// rows on each side. Building only these keeps a 10 000-row tree cheap to redraw.
pub fn visible_window(
    total: usize,
    offset_y: f32,
    viewport_height: f32,
    row_height: f32,
    overscan: usize,
) -> Range<usize> {
    if total == 0 || row_height <= 0.0 {
        return 0..0;
    }
    // Float to index: negative and NaN offsets saturate to 0, absurd ones are clamped below.
    let first = (offset_y.max(0.0) / row_height) as usize;
    let in_view = (viewport_height.max(0.0) / row_height).ceil() as usize + 1;
    let first = first.min(total.saturating_sub(1));
    let start = first.saturating_sub(overscan);
    let end = first
        .saturating_add(in_view)
        .saturating_add(overscan)
        .min(total);
    start..end
}

/// How the current row moves for Up, Down, Home and End.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Up,
    Down,
    First,
    Last,
}

impl Step {
    /// The row this step lands on, out of `total` rows, starting from `current`. The ends stop
    /// the movement (no wrap). With no current row, Down and First land on the first row and
    /// Up and Last on the last. `None` when there are no rows.
    pub fn target(self, current: Option<usize>, total: usize) -> Option<usize> {
        let last = total.checked_sub(1)?;
        Some(match (self, current) {
            (Self::First | Self::Down, None) => 0,
            (Self::Last | Self::Up, None) => last,
            (Self::First, Some(_)) => 0,
            (Self::Last, Some(_)) => last,
            (Self::Up, Some(index)) => index.min(last).saturating_sub(1),
            (Self::Down, Some(index)) => index.saturating_add(1).min(last),
        })
    }
}

/// The row of the folder that contains the row at `index`: the closest row above it that is
/// nested less deeply. `None` for a top-level row.
pub fn parent_row(rows: &[Row], index: usize) -> Option<usize> {
    let depth = rows.get(index)?.depth;
    rows[..index].iter().rposition(|row| row.depth < depth)
}

/// The first child of the folder at `index`, when it is expanded and has one.
pub fn first_child_row(rows: &[Row], index: usize) -> Option<usize> {
    let folder = rows.get(index)?;
    let child = rows.get(index.checked_add(1)?)?;
    (folder.expanded && folder.has_children && child.depth > folder.depth).then_some(index + 1)
}

/// The scroll offset that brings row `index` fully into a viewport of `viewport_height` that is
/// scrolled to `offset_y`, moving as little as possible. `None` when it is in view already.
pub fn reveal_offset(
    index: usize,
    row_height: f32,
    offset_y: f32,
    viewport_height: f32,
) -> Option<f32> {
    let top = index as f32 * row_height;
    let bottom = top + row_height;
    if top < offset_y {
        Some(top)
    } else if bottom > offset_y + viewport_height {
        // A viewport shorter than a row would push the row's top out of view: keep the top.
        Some((bottom - viewport_height).min(top).max(0.0))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::super::test_support::{folder, root_session, session};
    use super::*;

    fn names(model: &TreeModel) -> Vec<String> {
        model
            .rows()
            .iter()
            .map(|row| {
                let name = model.name_of(row.node).expect("row has a name");
                format!("{}{}", "  ".repeat(row.depth), name)
            })
            .collect()
    }

    /// Lab (Core, Edge) with sessions, and a top-level folder Cloud.
    struct Fixture {
        model: TreeModel,
        lab: Folder,
        core: Folder,
        edge: Folder,
        cloud: Folder,
        sw1: Session,
        sw2: Session,
        web: Session,
    }

    fn fixture() -> Fixture {
        let lab = folder("Lab", None);
        let core = folder("core", Some(lab.id));
        let edge = folder("Edge", Some(lab.id));
        let cloud = folder("Cloud", None);
        let sw1 = session("sw-1", core.id, "10.0.0.1", &["switch", "dc-a"]);
        let sw2 = session("SW-2", core.id, "10.0.0.2", &["switch"]);
        let web = session("web", cloud.id, "web.example.com", &["prod"]);
        let mut model = TreeModel::default();
        model.replace_all(
            [lab.clone(), core.clone(), edge.clone(), cloud.clone()],
            [sw1.clone(), sw2.clone(), web.clone()],
        );
        Fixture {
            model,
            lab,
            core,
            edge,
            cloud,
            sw1,
            sw2,
            web,
        }
    }

    #[test]
    fn rows_list_folders_before_sessions_sorted_ignoring_case() {
        let f = fixture();

        assert_eq!(
            names(&f.model),
            // `core` sorts before `Edge` ignoring case, and folders come before sessions.
            [
                "Cloud", "  web", "Lab", "  core", "    sw-1", "    SW-2", "  Edge"
            ]
        );
    }

    #[test]
    fn sessions_under_lists_nested_sessions_in_display_order_even_when_collapsed() {
        let mut f = fixture();
        let deep = folder("Deep", Some(f.edge.id));
        let tail = session("tail", deep.id, "10.0.0.9", &[]);
        let own = session("own", f.lab.id, "10.0.0.8", &[]);
        f.model.apply([
            Change::Folder(deep.clone()),
            Change::Session(tail.clone()),
            Change::Session(own.clone()),
        ]);
        f.model.toggle_collapsed(f.core.id);
        f.model.toggle_collapsed(f.lab.id);

        assert_eq!(
            f.model.sessions_under(f.lab.id),
            [f.sw1.id, f.sw2.id, tail.id, own.id]
        );
        assert_eq!(f.model.sessions_under(f.core.id), [f.sw1.id, f.sw2.id]);
        assert_eq!(f.model.sessions_under(f.cloud.id), [f.web.id]);
    }

    #[test]
    fn sessions_under_is_empty_for_an_empty_or_missing_folder() {
        let f = fixture();
        assert!(f.model.sessions_under(f.edge.id).is_empty());
        assert!(f.model.sessions_under(FolderId::random()).is_empty());
    }

    #[test]
    fn bulk_targets_are_the_selected_sessions_and_everything_below_selected_folders() {
        let mut f = fixture();
        let deep = folder("Deep", Some(f.edge.id));
        let tail = session("tail", deep.id, "10.0.0.9", &[]);
        let own = session("own", f.lab.id, "10.0.0.8", &[]);
        f.model.apply([
            Change::Folder(deep),
            Change::Session(tail.clone()),
            Change::Session(own.clone()),
        ]);
        f.model.toggle_collapsed(f.core.id);

        let targets = f.model.bulk_targets(&[
            NodeId::Folder(f.cloud.id),
            NodeId::Folder(f.lab.id),
            NodeId::Folder(f.edge.id),
        ]);

        // Tree order, nested folders and collapsed ones included, nothing listed twice.
        assert_eq!(
            targets.sessions,
            [f.web.id, f.sw1.id, f.sw2.id, tail.id, own.id]
        );
        assert_eq!(targets.folders, 3);
    }

    #[test]
    fn a_session_inside_a_selected_folder_is_not_listed_twice() {
        let f = fixture();

        let targets = f.model.bulk_targets(&[
            NodeId::Session(f.sw2.id),
            NodeId::Folder(f.core.id),
            NodeId::Session(f.web.id),
        ]);

        assert_eq!(targets.sessions, [f.web.id, f.sw1.id, f.sw2.id]);
        assert_eq!(targets.folders, 1);
    }

    #[test]
    fn bulk_targets_of_empty_or_unknown_nodes_are_empty() {
        let f = fixture();

        let targets = f.model.bulk_targets(&[
            NodeId::Folder(f.edge.id),
            NodeId::Folder(FolderId::random()),
            NodeId::Session(SessionId::random()),
        ]);

        assert!(targets.sessions.is_empty());
        assert_eq!(targets.folders, 1, "only the folder that exists counts");
    }

    #[test]
    fn direct_sessions_are_only_the_folders_own_in_display_order() {
        let mut f = fixture();
        let deep = folder("Deep", Some(f.edge.id));
        let tail = session("tail", deep.id, "10.0.0.9", &[]);
        let own = session("own", f.lab.id, "10.0.0.8", &[]);
        f.model.apply([
            Change::Folder(deep),
            Change::Session(tail.clone()),
            Change::Session(own.clone()),
        ]);
        f.model.toggle_collapsed(f.core.id);

        let direct = f.model.direct_sessions(f.lab.id);
        let nested: Vec<_> = f
            .model
            .sessions_under(f.lab.id)
            .into_iter()
            .filter(|id| !direct.contains(id))
            .collect();

        assert_eq!(direct, [own.id]);
        assert_eq!(nested, [f.sw1.id, f.sw2.id, tail.id]);
        assert_eq!(f.model.direct_sessions(f.core.id), [f.sw1.id, f.sw2.id]);
        assert!(f.model.direct_sessions(f.edge.id).is_empty());
        assert!(f.model.direct_sessions(FolderId::random()).is_empty());
    }

    /// The plan of a drop that only changes the parent.
    fn reparent_plan(node: NodeId, to: Option<FolderId>) -> MovePlan {
        MovePlan {
            node,
            to,
            reparent: true,
            orders: Vec::new(),
        }
    }

    fn with_order(mut session: Session, order: Option<u32>) -> Session {
        session.order = order;
        session
    }

    fn folder_with_order(name: &str, parent: Option<FolderId>, order: Option<u32>) -> Folder {
        Folder {
            order,
            ..folder(name, parent)
        }
    }

    /// A folder `F` holding sessions `s0`, `s1`, ... with the given orders.
    fn model_of(orders: &[Option<u32>]) -> (TreeModel, Vec<Session>) {
        let parent = folder("F", None);
        let sessions: Vec<Session> = orders
            .iter()
            .enumerate()
            .map(|(i, order)| with_order(session(&format!("s{i}"), parent.id, "h", &[]), *order))
            .collect();
        let mut model = TreeModel::default();
        model.replace_all([parent], sessions.clone());
        (model, sessions)
    }

    /// Stores what `changes` say, as the repo would.
    fn commit(model: &mut TreeModel, changes: &[OrderChange]) {
        let applied: Vec<Change> = changes
            .iter()
            .map(|change| match change.node {
                NodeId::Folder(id) => {
                    let mut folder = model.folder(id).expect("folder").clone();
                    folder.order = Some(change.to);
                    Change::Folder(folder)
                }
                NodeId::Session(id) => {
                    let mut session = model.session(id).expect("session").clone();
                    session.order = Some(change.to);
                    Change::Session(session)
                }
            })
            .collect();
        model.apply(applied);
    }

    /// The names under `F`, in display order.
    fn listed(model: &TreeModel) -> Vec<String> {
        names(model)
            .into_iter()
            .skip(1)
            .map(|name| name.trim().to_owned())
            .collect()
    }

    #[test]
    fn ordered_siblings_come_first_then_the_rest_by_name() {
        let parent = folder("F", None);
        let sessions = [
            with_order(session("zed", parent.id, "h", &[]), Some(0)),
            with_order(session("alpha", parent.id, "h", &[]), None),
            with_order(session("mid", parent.id, "h", &[]), Some(1)),
            with_order(session("Bravo", parent.id, "h", &[]), None),
            with_order(session("beta", parent.id, "h", &[]), Some(1)),
        ];
        let mut model = TreeModel::default();
        model.replace_all([parent], sessions);

        // The tie at order 1 falls back to the name; unordered ones follow, by name.
        assert_eq!(listed(&model), ["zed", "beta", "mid", "alpha", "Bravo"]);
    }

    #[test]
    fn folders_stay_above_sessions_whatever_their_order() {
        let parent = folder("F", None);
        let late = folder_with_order("late", Some(parent.id), Some(9));
        let early = folder_with_order("early", Some(parent.id), Some(0));
        let first = with_order(session("first", parent.id, "h", &[]), Some(0));
        let mut model = TreeModel::default();
        model.replace_all([parent, late, early], [first]);

        assert_eq!(listed(&model), ["early", "late", "first"]);
    }

    #[test]
    fn the_order_is_the_same_whatever_order_the_store_lists_files() {
        let (model, sessions) = model_of(&[Some(2), None, Some(0), None, Some(1)]);
        let mut again = TreeModel::default();
        let mut reversed = sessions.clone();
        reversed.reverse();
        let parent = model
            .folder(sessions[0].folder.expect("in F"))
            .expect("F")
            .clone();
        again.replace_all([parent], reversed);

        assert_eq!(listed(&again), listed(&model));
        assert_eq!(listed(&model), ["s2", "s4", "s0", "s1", "s3"]);
    }

    #[test]
    fn nothing_moves_with_no_siblings_or_one() {
        let (empty, _) = model_of(&[]);
        let stranger = NodeId::Session(SessionId::random());
        assert!(!empty.can_move(stranger, Direction::Down));
        assert!(
            empty
                .move_within_parent(stranger, Direction::Down)
                .is_empty()
        );

        let (one, sessions) = model_of(&[None]);
        let only = NodeId::Session(sessions[0].id);
        for direction in [Direction::Up, Direction::Down] {
            assert!(!one.can_move(only, direction));
            assert!(one.move_within_parent(only, direction).is_empty());
        }
    }

    #[test]
    fn two_siblings_swap_and_number_both_the_first_time() {
        let (mut model, s) = model_of(&[None, None]);
        let (a, b) = (NodeId::Session(s[0].id), NodeId::Session(s[1].id));
        assert!(!model.can_move(a, Direction::Up));
        assert!(model.can_move(a, Direction::Down));

        let changes = model.move_within_parent(a, Direction::Down);

        assert_eq!(
            changes,
            [
                OrderChange {
                    node: b,
                    from: None,
                    to: 0
                },
                OrderChange {
                    node: a,
                    from: None,
                    to: 1
                },
            ]
        );
        commit(&mut model, &changes);
        assert_eq!(listed(&model), ["s1", "s0"]);
        // At the end now: nothing to do, and the way back swaps just the two.
        assert!(model.move_within_parent(a, Direction::Down).is_empty());
        assert_eq!(model.move_within_parent(a, Direction::Up).len(), 2);
    }

    #[test]
    fn once_numbered_a_move_changes_only_the_two_that_swap() {
        let (mut model, s) = model_of(&[None; 5]);
        let ids: Vec<NodeId> = s.iter().map(|x| NodeId::Session(x.id)).collect();
        let first = model.move_within_parent(ids[0], Direction::Down);
        assert_eq!(first.len(), 5, "the first move numbers every sibling");
        commit(&mut model, &first);
        assert_eq!(listed(&model), ["s1", "s0", "s2", "s3", "s4"]);

        let changes = model.move_within_parent(ids[3], Direction::Up);

        assert_eq!(
            changes,
            [
                OrderChange {
                    node: ids[3],
                    from: Some(3),
                    to: 2
                },
                OrderChange {
                    node: ids[2],
                    from: Some(2),
                    to: 3
                },
            ]
        );
        commit(&mut model, &changes);
        assert_eq!(listed(&model), ["s1", "s0", "s3", "s2", "s4"]);
    }

    #[test]
    fn only_the_siblings_that_lack_their_number_are_written() {
        let (model, s) = model_of(&[Some(0), Some(1), None, None]);

        let changes = model.move_within_parent(NodeId::Session(s[3].id), Direction::Up);

        let touched: Vec<NodeId> = changes.iter().map(|c| c.node).collect();
        assert_eq!(
            touched,
            [NodeId::Session(s[3].id), NodeId::Session(s[2].id)],
            "s0 and s1 already hold 0 and 1"
        );
    }

    #[test]
    fn gaps_and_ties_left_by_a_script_are_renumbered() {
        let (mut model, s) = model_of(&[Some(5), Some(10), Some(10), Some(20)]);
        // Display: s0 (5), s1 (10), s2 (10), s3 (20); the tie sorts by name.
        let changes = model.move_within_parent(NodeId::Session(s[3].id), Direction::Up);
        assert_eq!(changes.len(), 4);
        commit(&mut model, &changes);

        assert_eq!(listed(&model), ["s0", "s1", "s3", "s2"]);
        let orders: Vec<_> = s
            .iter()
            .map(|x| model.session(x.id).and_then(|x| x.order))
            .collect();
        assert_eq!(orders, [Some(0), Some(1), Some(3), Some(2)]);
    }

    #[test]
    fn a_session_never_moves_above_a_folder_nor_a_folder_below_a_session() {
        let parent = folder("F", None);
        let f1 = folder("f1", Some(parent.id));
        let f2 = folder("f2", Some(parent.id));
        let s1 = session("s1", parent.id, "h", &[]);
        let mut model = TreeModel::default();
        model.replace_all([parent, f1.clone(), f2.clone()], [s1.clone()]);

        let session_node = NodeId::Session(s1.id);
        assert!(!model.can_move(session_node, Direction::Up));
        assert!(
            model
                .move_within_parent(session_node, Direction::Up)
                .is_empty()
        );
        let last_folder = NodeId::Folder(f2.id);
        assert!(!model.can_move(last_folder, Direction::Down));
        assert!(
            model
                .move_within_parent(last_folder, Direction::Down)
                .is_empty()
        );

        let changes = model.move_within_parent(last_folder, Direction::Up);
        assert!(changes.iter().all(|c| matches!(c.node, NodeId::Folder(_))));
        commit(&mut model, &changes);
        assert_eq!(listed(&model), ["f2", "f1", "s1"]);
    }

    #[test]
    fn collapsing_a_folder_hides_its_content_and_expand_all_restores_it() {
        let mut f = fixture();

        f.model.toggle_collapsed(f.lab.id);
        assert_eq!(names(&f.model), ["Cloud", "  web", "Lab"]);

        f.model.expand_all();
        assert_eq!(names(&f.model).len(), 7);

        f.model.collapse_all();
        assert_eq!(names(&f.model), ["Cloud", "Lab"]);
        let lab = f
            .model
            .rows()
            .into_iter()
            .find(|r| r.node == NodeId::Folder(f.lab.id));
        assert!(lab.is_some_and(|row| !row.expanded && row.has_children));
    }

    #[test]
    fn an_empty_folder_has_nothing_to_expand() {
        let f = fixture();
        let edge = f
            .model
            .rows()
            .into_iter()
            .find(|row| row.node == NodeId::Folder(f.edge.id))
            .expect("edge row");

        assert!(!edge.has_children);
        assert!(!edge.expanded);
    }

    #[test]
    fn filter_matches_name_host_and_tag_case_insensitively() {
        let mut f = fixture();

        f.model.set_filter("SW-2");
        assert_eq!(names(&f.model), ["Lab", "  core", "    SW-2"]);

        f.model.set_filter("10.0.0.1");
        assert_eq!(names(&f.model), ["Lab", "  core", "    sw-1"]);

        f.model.set_filter("  PROD ");
        assert_eq!(names(&f.model), ["Cloud", "  web"]);

        f.model.set_filter("dc-a");
        assert_eq!(names(&f.model), ["Lab", "  core", "    sw-1"]);

        f.model.set_filter("switch");
        assert_eq!(names(&f.model), ["Lab", "  core", "    sw-1", "    SW-2"]);
    }

    #[test]
    fn a_session_tagged_through_the_editor_text_is_found_by_that_tag() {
        let lab = folder("Lab", None);
        let mut tagged = session("sw-1", lab.id, "10.0.0.1", &[]);
        tagged.tags = transitus_core::model::Tags::parse("Rack 4, core").expect("tags");
        let other = session("sw-2", lab.id, "10.0.0.2", &["edge"]);
        let mut model = TreeModel::default();
        model.replace_all([lab.clone()], [tagged.clone(), other]);

        model.set_filter("rack 4");

        assert_eq!(names(&model), ["Lab", "  sw-1"]);
    }

    #[test]
    fn ranked_sessions_put_the_name_before_the_host_and_tags_and_stop_at_the_limit() {
        let f = fixture();
        let ranked = |text: &str, limit: usize| -> Vec<SessionId> {
            f.model
                .ranked_sessions(text, limit)
                .into_iter()
                .map(|info| info.id)
                .collect()
        };

        assert_eq!(ranked(" sw-2 ", 20), [f.sw2.id], "the exact name");
        assert_eq!(
            ranked("w", 20),
            [f.web.id, f.sw1.id, f.sw2.id],
            "prefix first"
        );
        assert_eq!(
            ranked("1", 20),
            [f.sw1.id, f.sw2.id],
            "sw-1 by its name before SW-2 by its host 10.0.0.2"
        );
        assert_eq!(ranked("PROD", 20), [f.web.id], "a tag");
        assert_eq!(ranked("w", 1), [f.web.id]);
        assert!(ranked("  ", 20).is_empty());
        assert!(ranked("nothing", 20).is_empty());
    }

    #[test]
    fn a_pattern_matches_part_of_the_name_host_or_tag() {
        let f = fixture();
        let ranked = |text: &str| -> Vec<SessionId> {
            f.model
                .ranked_sessions(text, 20)
                .into_iter()
                .map(|info| info.id)
                .collect()
        };

        assert_eq!(ranked("sw-*"), [f.sw1.id, f.sw2.id]);
        assert_eq!(ranked("SW-?"), [f.sw1.id, f.sw2.id]);
        assert_eq!(ranked("*-1"), [f.sw1.id]);
        assert_eq!(
            ranked("w*"),
            [f.web.id, f.sw1.id, f.sw2.id],
            "the whole-name match first, then the names that contain it"
        );
        assert_eq!(ranked("10.0.0.?"), [f.sw1.id, f.sw2.id], "the host");
        assert_eq!(ranked("pro*"), [f.web.id], "a tag");
        assert_eq!(
            ranked("ssh>sw-*"),
            [f.sw1.id, f.sw2.id],
            "the prefix is dropped"
        );
        assert_eq!(ranked("ssh>sw-1"), [f.sw1.id], "also without a pattern");
        assert!(ranked("*nothing*").is_empty());
    }

    #[test]
    fn a_folder_pattern_shows_the_folder_with_its_children() {
        let mut f = fixture();

        f.model.set_filter("c*e");

        assert_eq!(names(&f.model), ["Lab", "  core", "    sw-1", "    SW-2"]);

        f.model.set_filter("edg");
        assert_eq!(names(&f.model), ["Lab", "  Edge"]);
        f.model.set_filter("edg*");
        assert_eq!(names(&f.model), ["Lab", "  Edge"]);
        f.model.set_filter("dg*");
        assert_eq!(names(&f.model), ["Lab", "  Edge"], "contains, not anchored");
    }

    #[test]
    fn a_pattern_finds_a_name_with_text_after_it() {
        let lab = folder("Lab", None);
        let leaf = session("dc1-f1-dc_leaf-01", lab.id, "10.1.1.1", &[]);
        let other = session("dc2-f1-dc_spine-01", lab.id, "10.1.1.2", &[]);
        let mut model = TreeModel::default();
        model.replace_all([lab.clone()], [leaf.clone(), other]);

        model.set_filter("dc1-*leaf");

        assert_eq!(names(&model), ["Lab", "  dc1-f1-dc_leaf-01"]);
        let ranked: Vec<SessionId> = model
            .ranked_sessions("dc1-*leaf", 20)
            .into_iter()
            .map(|info| info.id)
            .collect();
        assert_eq!(ranked, [leaf.id]);
    }

    #[test]
    fn a_connect_match_carries_the_protocol_and_only_the_direct_parent_folder() {
        let mut f = fixture();
        let mut shell = session("web", f.cloud.id, "", &[]);
        shell.protocol = ProtocolConfig::LocalShell(Default::default());
        let mut top = session("web", f.cloud.id, "top.example", &[]);
        top.folder = None;
        let mut stray = session("web", f.cloud.id, "stray.example", &[]);
        stray.folder = Some(FolderId::random());
        f.model.apply([
            Change::Session(shell.clone()),
            Change::Session(top.clone()),
            Change::Session(stray.clone()),
        ]);

        let matches = f.model.ranked_sessions("web", 20);
        let of = |id: SessionId| matches.iter().find(|m| m.id == id).expect("a match");

        assert_eq!(of(f.web.id).protocol, "SSH");
        assert_eq!(of(shell.id).protocol, "SHELL");
        assert_eq!(of(f.web.id).parent.as_deref(), Some("Cloud"));
        assert_eq!(of(top.id).parent, None, "the top level");
        assert_eq!(of(stray.id).parent, None, "a folder that is gone");
        assert_eq!(of(f.web.id).host, "web.example.com");

        // `Lab` > `core` > `sw-1` names `core`, not the path.
        let nested = f.model.ranked_sessions("sw-1", 20);
        assert_eq!(nested[0].parent.as_deref(), Some("core"));
    }

    #[test]
    fn a_folder_name_and_a_protocol_are_shown_in_a_connect_match_but_not_searched() {
        let f = fixture();

        assert!(f.model.ranked_sessions("core", 20).is_empty(), "a folder");
        assert!(f.model.ranked_sessions("Lab", 20).is_empty(), "a folder");
        assert!(f.model.ranked_sessions("ssh", 20).is_empty(), "a protocol");
    }

    #[test]
    fn filter_matches_a_serial_session_by_its_device_path() {
        let mut f = fixture();
        let mut console = session("console", f.core.id, "", &[]);
        console.protocol = ProtocolConfig::Serial(transitus_core::model::SerialSessionConfig {
            port: "/dev/ttyUSB0".into(),
            baud_rate: Some(9600),
            data_bits: Some(transitus_core::model::DataBits::Eight),
            parity: Some(transitus_core::model::Parity::None),
            stop_bits: Some(transitus_core::model::StopBits::One),
            flow_control: Some(transitus_core::model::FlowControl::None),
            credential: None,
        });
        f.model.apply([Change::Session(console)]);

        f.model.set_filter("ttyusb");

        assert_eq!(names(&f.model), ["Lab", "  core", "    console"]);
    }

    #[test]
    fn a_local_shell_session_shows_and_matches_localhost() {
        let mut f = fixture();
        let mut shell = session("here", f.core.id, "", &[]);
        shell.protocol = ProtocolConfig::LocalShell(Default::default());
        assert_eq!(host_of(&shell), "localhost");
        f.model.apply([Change::Session(shell)]);

        f.model.set_filter("LOCALHOST");

        assert_eq!(names(&f.model), ["Lab", "  core", "    here"]);
    }

    #[test]
    fn a_folder_name_matches_the_filter_and_shows_everything_below_it() {
        let mut f = fixture();
        let deep = folder("Deep", Some(f.edge.id));
        let tail = session("tail", deep.id, "10.0.0.9", &[]);
        f.model.apply([Change::Folder(deep), Change::Session(tail)]);

        f.model.set_filter("LAB");
        assert_eq!(
            names(&f.model),
            [
                "Lab",
                "  core",
                "    sw-1",
                "    SW-2",
                "  Edge",
                "    Deep",
                "      tail"
            ],
            "a nested folder and session show with no match of their own, Cloud stays out"
        );

        f.model.set_filter("edge");
        assert_eq!(
            names(&f.model),
            ["Lab", "  Edge", "    Deep", "      tail"],
            "the ancestors show, the sibling folder core does not"
        );

        f.model.set_filter("cloud");
        assert_eq!(names(&f.model), ["Cloud", "  web"]);

        f.model.toggle_collapsed(f.core.id);
        f.model.set_filter("core");
        assert_eq!(
            names(&f.model),
            ["Lab", "  core", "    sw-1", "    SW-2"],
            "a collapsed folder opens under the filter"
        );

        f.model.set_filter("switch");
        assert_eq!(names(&f.model), ["Lab", "  core", "    sw-1", "    SW-2"]);
        f.model.set_filter("web");
        assert_eq!(names(&f.model), ["Cloud", "  web"]);
    }

    #[test]
    fn a_filter_with_no_match_shows_nothing_and_clearing_restores_the_tree() {
        let mut f = fixture();

        f.model.set_filter("nothing-like-this");
        assert!(f.model.rows().is_empty());

        f.model.set_filter("   ");
        assert!(!f.model.is_filtering());
        assert_eq!(f.model.rows().len(), 7);
    }

    #[test]
    fn sessions_dropped_into_another_folder_are_allowed_and_same_folder_is_not() {
        let f = fixture();

        assert_eq!(
            f.model.resolve_move(
                NodeId::Session(f.sw1.id),
                DropTarget::Node(NodeId::Folder(f.cloud.id))
            ),
            Ok(reparent_plan(NodeId::Session(f.sw1.id), Some(f.cloud.id)))
        );
        // Dropping on a session moves next to it, into its folder.
        assert_eq!(
            f.model
                .resolve_move(
                    NodeId::Session(f.sw1.id),
                    DropTarget::Node(NodeId::Session(f.web.id))
                )
                .map(|plan| plan.to),
            Ok(Some(f.cloud.id))
        );
        assert_eq!(
            f.model.resolve_move(
                NodeId::Session(f.sw1.id),
                DropTarget::Node(NodeId::Session(f.sw2.id))
            ),
            Err(MoveError::AlreadyThere)
        );
        assert_eq!(
            f.model
                .resolve_move(NodeId::Session(f.sw1.id), DropTarget::TopLevel),
            Ok(reparent_plan(NodeId::Session(f.sw1.id), None))
        );
    }

    #[test]
    fn dropping_a_session_with_a_missing_folder_on_the_top_level_clears_the_folder() {
        let mut f = fixture();
        let orphan = session("orphan", FolderId::random(), "10.0.0.9", &[]);
        let top_level_session = root_session("loose", "10.0.0.8", &[]);
        f.model.apply([
            Change::Session(orphan.clone()),
            Change::Session(top_level_session.clone()),
        ]);
        let orphan = NodeId::Session(orphan.id);

        assert_eq!(f.model.parent_of(orphan), None, "it shows at the top level");
        assert_eq!(
            f.model.resolve_move(orphan, DropTarget::TopLevel),
            Ok(reparent_plan(orphan, None))
        );
        assert_eq!(
            f.model.resolve_move(
                orphan,
                DropTarget::Node(NodeId::Session(top_level_session.id))
            ),
            Ok(reparent_plan(orphan, None))
        );
        // A session that really is at the top level is still already there.
        assert_eq!(
            f.model
                .resolve_move(NodeId::Session(top_level_session.id), DropTarget::TopLevel),
            Err(MoveError::AlreadyThere)
        );
    }

    #[test]
    fn a_folder_cannot_move_into_itself_or_its_own_descendant() {
        let f = fixture();
        let lab = NodeId::Folder(f.lab.id);

        assert_eq!(
            f.model.resolve_move(lab, DropTarget::Node(lab)),
            Err(MoveError::IntoSelf)
        );
        assert_eq!(
            f.model
                .resolve_move(lab, DropTarget::Node(NodeId::Folder(f.core.id))),
            Err(MoveError::IntoDescendant)
        );
        // A session inside a descendant resolves to that descendant.
        assert_eq!(
            f.model
                .resolve_move(lab, DropTarget::Node(NodeId::Session(f.sw1.id))),
            Err(MoveError::IntoDescendant)
        );
        assert_eq!(
            f.model
                .resolve_move(
                    NodeId::Folder(f.core.id),
                    DropTarget::Node(NodeId::Folder(f.cloud.id))
                )
                .map(|plan| plan.to),
            Ok(Some(f.cloud.id))
        );
        assert_eq!(
            f.model
                .resolve_move(NodeId::Folder(f.core.id), DropTarget::TopLevel)
                .map(|plan| plan.to),
            Ok(None)
        );
        assert_eq!(
            f.model.resolve_move(lab, DropTarget::TopLevel),
            Err(MoveError::AlreadyThere)
        );
    }

    #[test]
    fn a_move_of_or_onto_a_missing_node_is_refused() {
        let f = fixture();
        let ghost = NodeId::Folder(FolderId::random());

        assert_eq!(
            f.model.resolve_move(ghost, DropTarget::TopLevel),
            Err(MoveError::Unknown)
        );
        assert_eq!(
            f.model
                .resolve_move(NodeId::Session(f.sw1.id), DropTarget::Node(ghost)),
            Err(MoveError::Unknown)
        );
    }

    #[test]
    fn deleting_a_folder_lists_its_whole_subtree_children_first() {
        let f = fixture();

        let plan = f.model.delete_plan(&[NodeId::Folder(f.lab.id)]);

        assert_eq!(plan.folders.len(), 3);
        let position = |id| plan.folders.iter().position(|f| *f == id).expect("listed");
        assert!(position(f.core.id) < position(f.lab.id));
        assert!(position(f.edge.id) < position(f.lab.id));
        let mut sessions = plan.sessions.clone();
        sessions.sort_by_key(|id| id.0);
        let mut expected = vec![f.sw1.id, f.sw2.id];
        expected.sort_by_key(|id| id.0);
        assert_eq!(sessions, expected);
    }

    #[test]
    fn deleting_a_folder_and_a_session_inside_it_counts_the_session_once() {
        let f = fixture();

        let plan = f.model.delete_plan(&[
            NodeId::Session(f.sw1.id),
            NodeId::Folder(f.core.id),
            NodeId::Folder(f.core.id),
            NodeId::Folder(FolderId::random()),
        ]);

        assert_eq!(plan.folders, vec![f.core.id]);
        assert_eq!(plan.sessions.len(), 2);
    }

    #[test]
    fn duplicating_a_session_gets_a_fresh_id_and_an_unused_name() {
        let mut f = fixture();

        let first = f
            .model
            .duplicate_plan(NodeId::Session(f.web.id))
            .expect("plan");
        assert_eq!(first.sessions[0].name, "web (copy)");
        assert_ne!(first.sessions[0].id, f.web.id);
        assert_eq!(first.sessions[0].folder, Some(f.cloud.id));
        assert_eq!(first.sessions[0].protocol, f.web.protocol);
        assert_eq!(first.root, NodeId::Session(first.sessions[0].id));

        f.model.apply([Change::Session(first.sessions[0].clone())]);
        let second = f
            .model
            .duplicate_plan(NodeId::Session(f.web.id))
            .expect("plan");
        assert_eq!(second.sessions[0].name, "web (copy 2)");
    }

    #[test]
    fn a_duplicate_keeps_the_color_of_its_original() {
        let mut f = fixture();
        let mut marked = f.web.clone();
        marked.accent = Some(transitus_core::model::SessionAccent::Green);
        f.model.apply([Change::Session(marked)]);

        let plan = f
            .model
            .duplicate_plan(NodeId::Session(f.web.id))
            .expect("plan");

        assert_eq!(
            plan.sessions[0].accent,
            Some(transitus_core::model::SessionAccent::Green)
        );
    }

    #[test]
    fn duplicating_a_folder_copies_the_subtree_under_new_ids() {
        let f = fixture();

        let plan = f
            .model
            .duplicate_plan(NodeId::Folder(f.lab.id))
            .expect("plan");

        assert_eq!(plan.folders.len(), 3);
        assert_eq!(plan.sessions.len(), 2);
        let ids: HashSet<FolderId> = plan.folders.iter().map(|f| f.id).collect();
        assert!(!ids.contains(&f.lab.id) && !ids.contains(&f.core.id));
        let root = plan
            .folders
            .iter()
            .find(|folder| NodeId::Folder(folder.id) == plan.root)
            .expect("root copy");
        assert_eq!(root.name, "Lab (copy)");
        assert_eq!(root.parent, None);
        let core_copy = plan
            .folders
            .iter()
            .find(|f| f.name == "core")
            .expect("core copy");
        assert_eq!(core_copy.parent, Some(root.id));
        assert!(plan.sessions.iter().all(|s| s.folder == Some(core_copy.id)));
        // The copy is applied as a whole: the new tree has the same shape twice.
        let mut model = TreeModel::default();
        model.replace_all(
            f.model
                .folders
                .values()
                .map(|e| e.folder.clone())
                .chain(plan.folders.clone()),
            f.model
                .sessions
                .values()
                .map(|e| e.session.clone())
                .chain(plan.sessions.clone()),
        );
        assert_eq!(model.rows().len(), 7 + 5);
    }

    #[test]
    fn a_copy_into_another_folder_keeps_its_name_unless_a_sibling_has_it() {
        let f = fixture();

        let elsewhere = f
            .model
            .copy_plan(NodeId::Session(f.sw1.id), Some(f.edge.id))
            .expect("plan");
        assert_eq!(elsewhere.sessions[0].name, "sw-1");
        assert_eq!(elsewhere.sessions[0].folder, Some(f.edge.id));
        assert_ne!(elsewhere.sessions[0].id, f.sw1.id);

        let beside = f
            .model
            .copy_plan(NodeId::Session(f.sw1.id), Some(f.core.id))
            .expect("plan");
        assert_eq!(beside.sessions[0].name, "sw-1 (copy)");

        let top = f
            .model
            .copy_plan(NodeId::Session(f.sw1.id), None)
            .expect("plan");
        assert_eq!(top.sessions[0].folder, None);
        assert_eq!(top.sessions[0].name, "sw-1");
    }

    #[test]
    fn a_folder_copy_lands_under_the_given_parent_with_its_subtree() {
        let f = fixture();

        let plan = f
            .model
            .copy_plan(NodeId::Folder(f.core.id), Some(f.cloud.id))
            .expect("plan");

        assert_eq!(plan.folders.len(), 1);
        assert_eq!(plan.folders[0].name, "core");
        assert_eq!(plan.folders[0].parent, Some(f.cloud.id));
        assert_eq!(plan.sessions.len(), 2);
        assert!(
            plan.sessions
                .iter()
                .all(|s| s.folder == Some(plan.folders[0].id))
        );

        let beside = f
            .model
            .copy_plan(NodeId::Folder(f.core.id), Some(f.lab.id))
            .expect("plan");
        assert_eq!(beside.folders[0].name, "core (copy)");
        assert!(
            f.model
                .copy_plan(NodeId::Folder(FolderId::random()), None)
                .is_none()
        );
    }

    /// Resolves a drop and stores it as the panel does: the orders, then the new parent.
    fn dropped(model: &mut TreeModel, source: NodeId, target: DropTarget) -> MovePlan {
        let plan = model.resolve_move(source, target).expect("an allowed drop");
        commit(model, &plan.orders);
        if plan.reparent {
            let moved = match source {
                NodeId::Folder(id) => {
                    let mut folder = model.folder(id).expect("folder").clone();
                    folder.parent = plan.to;
                    Change::Folder(folder)
                }
                NodeId::Session(id) => {
                    let mut session = model.session(id).expect("session").clone();
                    session.folder = plan.to;
                    Change::Session(session)
                }
            };
            model.apply([moved]);
        }
        plan
    }

    #[test]
    fn dropping_above_or_below_a_sibling_places_the_node_there() {
        let (mut model, s) = model_of(&[None; 4]);
        let node = |i: usize| NodeId::Session(s[i].id);

        let plan = dropped(&mut model, node(3), DropTarget::Before(node(1)));
        assert_eq!(listed(&model), ["s0", "s3", "s1", "s2"]);
        assert!(!plan.reparent, "the folder is the same");
        assert_eq!(plan.orders.len(), 4, "the first move numbers every sibling");

        let plan = dropped(&mut model, node(0), DropTarget::After(node(2)));
        assert_eq!(listed(&model), ["s3", "s1", "s2", "s0"]);
        assert_eq!(plan.orders.len(), 4, "everyone shifts one place");

        let plan = dropped(&mut model, node(1), DropTarget::After(node(2)));
        assert_eq!(listed(&model), ["s3", "s2", "s1", "s0"]);
        let touched: Vec<_> = plan.orders.iter().map(|change| change.node).collect();
        assert_eq!(
            touched,
            [node(2), node(1)],
            "only the swapped pair is stored"
        );
    }

    #[test]
    fn dropping_where_the_node_already_is_changes_nothing() {
        let (model, s) = model_of(&[None; 3]);
        let node = |i: usize| NodeId::Session(s[i].id);

        for target in [
            DropTarget::Before(node(2)),
            DropTarget::After(node(0)),
            DropTarget::Before(node(1)),
            DropTarget::After(node(1)),
        ] {
            assert_eq!(
                model.resolve_move(node(1), target),
                Err(MoveError::AlreadyThere),
                "{target:?}"
            );
        }
        assert_eq!(listed(&model), ["s0", "s1", "s2"]);

        // Numbered or not, the display order is what counts.
        let (numbered, s) = model_of(&[Some(0), Some(1), Some(2)]);
        assert_eq!(
            numbered.resolve_move(
                NodeId::Session(s[0].id),
                DropTarget::Before(NodeId::Session(s[1].id))
            ),
            Err(MoveError::AlreadyThere)
        );
    }

    #[test]
    fn dropping_next_to_a_row_in_another_folder_moves_the_node_there_in_place() {
        let mut f = fixture();
        let sw1 = NodeId::Session(f.sw1.id);
        let web = NodeId::Session(f.web.id);

        let plan = dropped(&mut f.model, sw1, DropTarget::Before(web));
        assert_eq!(plan.to, Some(f.cloud.id));
        assert!(plan.reparent);
        assert_eq!(
            names(&f.model)[..3],
            ["Cloud", "  sw-1", "  web"],
            "above web in Cloud"
        );

        let plan = dropped(&mut f.model, sw1, DropTarget::After(web));
        assert_eq!(plan.to, Some(f.cloud.id));
        assert!(!plan.reparent, "it is in Cloud already");
        assert_eq!(names(&f.model)[..3], ["Cloud", "  web", "  sw-1"]);
    }

    #[test]
    fn dropping_next_to_a_top_level_row_moves_the_node_to_the_top_level() {
        let mut f = fixture();
        let core = NodeId::Folder(f.core.id);
        let loose = root_session("loose", "10.0.0.8", &[]);
        f.model.apply([Change::Session(loose.clone())]);

        let plan = dropped(
            &mut f.model,
            core,
            DropTarget::Before(NodeId::Folder(f.cloud.id)),
        );
        assert_eq!(plan.to, None);
        assert!(plan.reparent);
        assert_eq!(f.model.parent_of(core), None);
        assert_eq!(
            names(&f.model)[..4],
            ["core", "  sw-1", "  SW-2", "Cloud"],
            "core is the first top-level folder"
        );

        let sw1 = NodeId::Session(f.sw1.id);
        let plan = dropped(
            &mut f.model,
            sw1,
            DropTarget::After(NodeId::Session(loose.id)),
        );
        assert_eq!(plan.to, None);
        assert_eq!(f.model.parent_of(sw1), None);
        assert_eq!(
            names(&f.model).last().map(String::as_str),
            Some("sw-1"),
            "after loose at the top level"
        );
    }

    #[test]
    fn dropping_on_the_middle_of_a_folder_still_moves_into_it_without_reordering() {
        let f = fixture();

        let plan = f
            .model
            .resolve_move(
                NodeId::Session(f.web.id),
                DropTarget::Node(NodeId::Folder(f.edge.id)),
            )
            .expect("allowed");

        assert_eq!(
            plan,
            reparent_plan(NodeId::Session(f.web.id), Some(f.edge.id))
        );
    }

    #[test]
    fn a_folder_cannot_be_dropped_above_or_below_a_row_in_its_own_subtree() {
        let f = fixture();
        let lab = NodeId::Folder(f.lab.id);
        let core = NodeId::Folder(f.core.id);

        for target in [
            DropTarget::Before(NodeId::Folder(f.core.id)),
            DropTarget::After(NodeId::Session(f.sw1.id)),
            DropTarget::Before(NodeId::Folder(f.edge.id)),
        ] {
            let error = f.model.resolve_move(lab, target).expect_err("refused");
            assert!(
                matches!(error, MoveError::IntoSelf | MoveError::IntoDescendant),
                "{target:?}: {error:?}"
            );
        }
        // Next to a row of the folder itself means inside it.
        assert_eq!(
            f.model
                .resolve_move(core, DropTarget::After(NodeId::Session(f.sw1.id))),
            Err(MoveError::IntoSelf)
        );
        assert_eq!(
            f.model
                .resolve_move(lab, DropTarget::Before(NodeId::Folder(FolderId::random()))),
            Err(MoveError::Unknown)
        );
    }

    #[test]
    fn folders_and_sessions_stay_apart_when_dropped_next_to_the_other_kind() {
        let mut f = fixture();
        let inside = session("inside", f.lab.id, "10.0.0.7", &[]);
        f.model.apply([Change::Session(inside.clone())]);
        let inside = NodeId::Session(inside.id);
        let cloud = NodeId::Folder(f.cloud.id);

        // A folder dropped on a session joins the end of the folders.
        dropped(&mut f.model, cloud, DropTarget::Before(inside));
        assert_eq!(
            names(&f.model)[..4],
            ["Lab", "  core", "    sw-1", "    SW-2"]
        );
        assert_eq!(f.model.parent_of(cloud), Some(f.lab.id));
        let top = names(&f.model);
        let at = |name: &str| top.iter().position(|n| n.trim() == name).expect(name);
        assert!(at("Edge") < at("Cloud") && at("Cloud") < at("inside"));

        // A session dropped on a folder joins the top of the sessions.
        let web = NodeId::Session(f.web.id);
        dropped(
            &mut f.model,
            web,
            DropTarget::After(NodeId::Folder(f.edge.id)),
        );
        let top = names(&f.model);
        let at = |name: &str| top.iter().position(|n| n.trim() == name).expect(name);
        assert!(at("Cloud") < at("web") && at("web") < at("inside"));
    }

    #[test]
    fn a_stale_stored_order_is_what_the_plan_reports_as_from() {
        let (model, s) = model_of(&[Some(5), None, Some(5)]);
        let plan = model
            .resolve_move(
                NodeId::Session(s[1].id),
                DropTarget::Before(NodeId::Session(s[0].id)),
            )
            .expect("allowed");

        for change in &plan.orders {
            assert_eq!(change.from, model.order_of(change.node));
        }
        assert!(plan.orders.iter().any(|change| change.from == Some(5)));
    }

    #[test]
    fn the_pointer_height_picks_before_into_or_after() {
        let session = NodeId::Session(SessionId::random());
        let folder = NodeId::Folder(FolderId::random());

        assert_eq!(
            DropTarget::in_row(session, 0.1, false),
            DropTarget::Before(session)
        );
        assert_eq!(
            DropTarget::in_row(session, 0.49, false),
            DropTarget::Before(session)
        );
        assert_eq!(
            DropTarget::in_row(session, 0.5, false),
            DropTarget::After(session)
        );
        assert_eq!(
            DropTarget::in_row(session, 0.99, true),
            DropTarget::After(session)
        );

        assert_eq!(
            DropTarget::in_row(folder, 0.1, false),
            DropTarget::Before(folder)
        );
        assert_eq!(
            DropTarget::in_row(folder, 0.25, false),
            DropTarget::Node(folder)
        );
        assert_eq!(
            DropTarget::in_row(folder, 0.5, false),
            DropTarget::Node(folder)
        );
        assert_eq!(
            DropTarget::in_row(folder, 0.75, false),
            DropTarget::After(folder)
        );
        // An open folder's bottom quarter sits on top of its first child.
        assert_eq!(
            DropTarget::in_row(folder, 0.9, true),
            DropTarget::Node(folder)
        );
        assert_eq!(
            DropTarget::in_row(folder, 0.1, true),
            DropTarget::Before(folder)
        );
    }

    #[test]
    fn the_content_of_a_selected_folder_is_not_moved_on_its_own() {
        let f = fixture();
        let lab = NodeId::Folder(f.lab.id);
        let core = NodeId::Folder(f.core.id);
        let sw1 = NodeId::Session(f.sw1.id);
        let web = NodeId::Session(f.web.id);

        assert_eq!(f.model.outermost(&[lab, core, sw1, web]), [lab, web]);
        assert_eq!(f.model.outermost(&[core, sw1]), [core]);
        assert_eq!(f.model.outermost(&[sw1, web]), [sw1, web]);
    }

    #[test]
    fn every_target_but_the_top_level_names_its_row() {
        let session = NodeId::Session(SessionId::random());

        assert_eq!(DropTarget::TopLevel.row(), None);
        for target in [
            DropTarget::Node(session),
            DropTarget::Before(session),
            DropTarget::After(session),
        ] {
            assert_eq!(target.row(), Some(session));
        }
    }

    #[test]
    fn the_drop_parent_is_the_folder_itself_or_the_folder_of_a_session() {
        let f = fixture();

        assert_eq!(f.model.drop_parent(DropTarget::TopLevel), Ok(None));
        assert_eq!(
            f.model
                .drop_parent(DropTarget::Node(NodeId::Folder(f.edge.id))),
            Ok(Some(f.edge.id))
        );
        assert_eq!(
            f.model
                .drop_parent(DropTarget::Node(NodeId::Session(f.sw1.id))),
            Ok(Some(f.core.id))
        );
        assert_eq!(
            f.model
                .drop_parent(DropTarget::Node(NodeId::Folder(FolderId::random()))),
            Err(MoveError::Unknown)
        );
    }

    #[test]
    fn a_subtree_opens_and_closes_without_touching_the_rest() {
        let mut f = fixture();
        f.model.toggle_collapsed(f.cloud.id);

        f.model.collapse_subtree(f.lab.id);
        assert!(f.model.is_collapsed(f.lab.id) && f.model.is_collapsed(f.core.id));
        assert!(
            !f.model.is_collapsed(f.edge.id),
            "a folder with nothing in it has nothing to close"
        );
        assert!(
            f.model.is_collapsed(f.cloud.id),
            "a sibling is left as it was"
        );

        f.model.expand_subtree(f.lab.id);
        assert!(!f.model.is_collapsed(f.lab.id) && !f.model.is_collapsed(f.core.id));
        assert!(f.model.is_collapsed(f.cloud.id), "still as it was");

        f.model.expand_subtree(FolderId::random());
        f.model.collapse_subtree(FolderId::random());
        assert!(
            !f.model.is_collapsed(f.lab.id),
            "an unknown folder changes nothing"
        );
    }

    #[test]
    fn restoring_the_closed_folders_keeps_only_those_that_exist() {
        let mut f = fixture();
        let gone = FolderId::random();

        f.model.restore_collapsed([f.lab.id, gone]);

        assert!(f.model.is_collapsed(f.lab.id));
        assert!(!f.model.is_collapsed(f.cloud.id));
        assert_eq!(f.model.collapsed_folders(), HashSet::from([f.lab.id]));
    }

    #[test]
    fn the_closed_folders_leave_out_a_folder_that_was_deleted() {
        let mut f = fixture();
        f.model.toggle_collapsed(f.cloud.id);
        f.model.toggle_collapsed(f.lab.id);

        f.model.apply([Change::FolderRemoved(f.cloud.id)]);

        assert_eq!(f.model.collapsed_folders(), HashSet::from([f.lab.id]));
    }

    #[test]
    fn a_move_request_lists_folders_by_path_without_the_moved_ones() {
        let f = fixture();

        let sessions = f.model.move_request(vec![NodeId::Session(f.sw1.id)]);
        assert_eq!(
            sessions.folders(),
            [
                (f.cloud.id, "/Cloud".to_owned()),
                (f.lab.id, "/Lab".to_owned()),
                (f.core.id, "/Lab/core".to_owned()),
                (f.edge.id, "/Lab/Edge".to_owned()),
            ]
        );
        assert_eq!(sessions.here(), Some(Some(f.core.id)));

        let folder = f.model.move_request(vec![NodeId::Folder(f.lab.id)]);
        assert_eq!(folder.folders(), [(f.cloud.id, "/Cloud".to_owned())]);
        assert_eq!(folder.here(), Some(None));

        let apart = f
            .model
            .move_request(vec![NodeId::Session(f.sw1.id), NodeId::Session(f.web.id)]);
        assert_eq!(apart.here(), None, "they are not in one place");
        assert_eq!(apart.subject(), strings::move_subject(None, 2));
    }

    #[test]
    fn a_copy_avoids_a_sibling_name_that_differs_only_in_case() {
        let mut f = fixture();
        let upper = session("Web", f.core.id, "w.example", &[]);
        let loud = folder("EDGE", Some(f.cloud.id));
        f.model
            .apply([Change::Session(upper.clone()), Change::Folder(loud.clone())]);

        let copy = f
            .model
            .copy_plan(NodeId::Session(upper.id), Some(f.cloud.id))
            .expect("plan");
        assert_eq!(copy.sessions[0].name, "Web (copy)");

        let copy = f
            .model
            .copy_plan(NodeId::Folder(loud.id), Some(f.lab.id))
            .expect("plan");
        assert_eq!(copy.folders[0].name, "EDGE (copy)");

        let free = f
            .model
            .copy_plan(NodeId::Session(upper.id), Some(f.edge.id))
            .expect("plan");
        assert_eq!(free.sessions[0].name, "Web", "a free name is kept");
    }

    #[test]
    fn a_move_beside_a_same_kind_case_twin_is_refused() {
        let mut f = fixture();
        let upper = session("Web", f.core.id, "w.example", &[]);
        let folder_twin = folder("WEB", Some(f.lab.id));
        f.model.apply([
            Change::Session(upper.clone()),
            Change::Folder(folder_twin.clone()),
        ]);
        let cloud = DropTarget::Node(NodeId::Folder(f.cloud.id));

        assert_eq!(
            f.model.resolve_move(NodeId::Session(upper.id), cloud),
            Err(MoveError::NameTaken)
        );
        assert_eq!(
            f.model
                .resolve_move(NodeId::Folder(folder_twin.id), cloud)
                .map(|plan| plan.to),
            Ok(Some(f.cloud.id)),
            "a folder and a session are separate namespaces"
        );
        assert_eq!(
            f.model
                .resolve_move(NodeId::Session(upper.id), DropTarget::TopLevel)
                .map(|plan| plan.to),
            Ok(None)
        );
    }

    #[test]
    fn a_node_is_not_its_own_name_twin() {
        let f = fixture();
        let node = NodeId::Session(f.web.id);

        assert!(!f.model.name_taken(Some(f.cloud.id), node, "WEB"));
        assert!(f.model.name_taken(Some(f.core.id), node, "SW-1"));
        assert!(!f.model.name_taken(Some(f.core.id), node, "web"));
    }

    #[test]
    fn new_folders_get_unique_names_among_siblings() {
        let mut f = fixture();

        let first = f.model.new_folder(Some(f.lab.id));
        assert_eq!(first.name, strings::new_folder_name(1));
        f.model.apply([Change::Folder(first.clone())]);

        let second = f.model.new_folder(Some(f.lab.id));
        assert_eq!(second.name, strings::new_folder_name(2));
        assert_eq!(second.parent, Some(f.lab.id));
        assert_ne!(second.id, first.id);
    }

    #[test]
    fn names_are_trimmed_and_checked() {
        assert_eq!(validate_name("  core-1 "), Ok("core-1".to_owned()));
        assert_eq!(validate_name("   "), Err(NameError::Empty));
        assert_eq!(validate_name("a\nb"), Err(NameError::ControlCharacter));
        assert_eq!(
            validate_name(&"x".repeat(MAX_NAME_CHARS)),
            Ok("x".repeat(128))
        );
        assert_eq!(
            validate_name(&"x".repeat(MAX_NAME_CHARS + 1)),
            Err(NameError::TooLong)
        );
    }

    #[test]
    fn a_session_without_a_folder_sits_at_the_top_level_after_the_folders() {
        let mut f = fixture();
        let top = root_session("top", "h", &[]);
        f.model.apply([Change::Session(top.clone())]);
        let node = NodeId::Session(top.id);

        assert_eq!(
            names(&f.model),
            [
                "Cloud", "  web", "Lab", "  core", "    sw-1", "    SW-2", "  Edge", "top"
            ]
        );
        assert_eq!(f.model.parent_of(node), None);
        assert_eq!(
            f.model.resolve_move(node, DropTarget::TopLevel),
            Err(MoveError::AlreadyThere)
        );
        assert_eq!(
            f.model
                .resolve_move(node, DropTarget::Node(NodeId::Folder(f.core.id)))
                .map(|plan| plan.to),
            Ok(Some(f.core.id))
        );
        let copy = f.model.duplicate_plan(node).expect("plan");
        assert_eq!(copy.sessions[0].folder, None);
        assert_eq!(copy.sessions[0].name, "top (copy)");
    }

    #[test]
    fn broken_parents_and_folders_show_at_the_top_level() {
        let mut f = fixture();
        let orphan_folder = folder("Orphan", Some(FolderId::random()));
        let orphan_session = session("lost", FolderId::random(), "h", &[]);
        f.model.apply([
            Change::Folder(orphan_folder),
            Change::Session(orphan_session),
        ]);

        let rows = names(&f.model);

        assert!(rows.contains(&"Orphan".to_owned()));
        assert!(rows.contains(&"lost".to_owned()));
    }

    #[test]
    fn a_folder_cycle_is_broken_and_every_folder_still_appears_once() {
        let mut a = folder("A", None);
        let mut b = folder("B", None);
        let c = folder("C", Some(b.id));
        a.parent = Some(b.id);
        b.parent = Some(a.id);
        let inside = session("s", c.id, "h", &[]);
        let selfish = {
            let mut folder = folder("Self", None);
            folder.parent = Some(folder.id);
            folder
        };
        let mut model = TreeModel::default();

        model.replace_all([a, b, c, selfish], [inside]);
        let rows = names(&model);

        // A opens the cycle (first by name); B sits under A, C under B, and Self is top level.
        assert_eq!(rows, ["A", "  B", "    C", "      s", "Self"]);
    }

    #[test]
    fn selection_supports_single_toggle_and_range() {
        let f = fixture();
        let rows = f.model.rows();
        let node = |i: usize| rows[i].node;
        let mut selection = Selection::default();

        selection.select_only(node(1));
        selection.toggle(node(3));
        assert_eq!(selection.ordered(&rows), vec![node(1), node(3)]);

        selection.toggle(node(1));
        assert_eq!(selection.ordered(&rows), vec![node(3)]);

        selection.select_only(node(2));
        selection.extend_to(node(5), &rows);
        assert_eq!(
            selection.ordered(&rows),
            vec![node(2), node(3), node(4), node(5)]
        );
        selection.extend_to(node(0), &rows);
        assert_eq!(
            selection.len(),
            3,
            "the range runs from the anchor, not the last click"
        );
    }

    #[test]
    fn selection_only_keeps_visible_nodes_and_lists_sessions_in_display_order() {
        let mut f = fixture();
        let rows = f.model.rows();
        let mut selection = Selection::default();
        for row in &rows {
            selection.toggle(row.node);
        }
        assert_eq!(selection.len(), 7);
        assert_eq!(
            selection.sessions(&rows),
            vec![f.web.id, f.sw1.id, f.sw2.id],
            "sessions come out in display order, folders are not connectable"
        );

        f.model.toggle_collapsed(f.lab.id);
        selection.retain_visible(&f.model.rows());

        assert_eq!(selection.len(), 3);
        assert_eq!(selection.sessions(&f.model.rows()), vec![f.web.id]);
    }

    #[test]
    fn target_folder_follows_a_single_selection() {
        let f = fixture();

        assert_eq!(
            f.model.target_folder(&[NodeId::Folder(f.core.id)]),
            Some(f.core.id)
        );
        assert_eq!(
            f.model.target_folder(&[NodeId::Session(f.web.id)]),
            Some(f.cloud.id)
        );
        assert_eq!(f.model.target_folder(&[]), None);
        assert_eq!(
            f.model
                .target_folder(&[NodeId::Folder(f.core.id), NodeId::Folder(f.lab.id)]),
            None
        );
    }

    #[test]
    fn the_window_covers_the_viewport_plus_overscan_and_stays_in_range() {
        // 20 px rows in a 100 px viewport scrolled to row 10.
        assert_eq!(visible_window(1000, 200.0, 100.0, 20.0, 3), 7..19);
        assert_eq!(visible_window(1000, 0.0, 100.0, 20.0, 3), 0..9);
        assert_eq!(visible_window(5, 0.0, 100.0, 20.0, 3), 0..5);
        // A stale offset past the end still yields rows.
        assert_eq!(visible_window(50, 1.0e9, 100.0, 20.0, 3), 46..50);
        assert_eq!(visible_window(0, 0.0, 100.0, 20.0, 3), 0..0);
        assert_eq!(visible_window(10, f32::NAN, 100.0, 20.0, 0), 0..6);
    }

    /// The small and large session counts of the cost tests: 16x apart, so linear work grows
    /// about 16-25x and quadratic work about 256x.
    const SMALL_TREE: usize = 625;
    const LARGE_TREE: usize = 10_000;

    /// `count` sessions tagged `bulk` spread over `folder_count` top-level folders.
    fn bulk_fixture(count: usize, folder_count: usize) -> (Vec<Folder>, Vec<Session>) {
        let folders: Vec<Folder> = (0..folder_count)
            .map(|i| folder(&format!("dc-{i:03}"), None))
            .collect();
        let sessions = (0..count)
            .map(|i| {
                session(
                    &format!("host-{i:05}"),
                    folders[i % folders.len()].id,
                    &format!("10.{}.{}.{}", i / 65_536, (i / 256) % 256, i % 256),
                    &["bulk"],
                )
            })
            .collect();
        (folders, sessions)
    }

    /// Cost claims in the module docs: indexing and a broad filter scale linearly with the
    /// session count. Counts the unit steps (sort comparisons, filter matches, row visits,
    /// ancestor hops; see [`work`]) for 625 and 10 000 sessions (16x the sessions) in two
    /// shapes - many folders of 25 sessions, and four folders whose child lists grow with the
    /// count - and asserts the step count grows by at most `STEP_RATIO_LIMIT` times. The counts
    /// do not depend on the machine's speed or load, so the check cannot flake: linear work
    /// lands near 16-25x and a quadratic implementation near 256x. It sees only the counted
    /// steps; [`a_ten_thousand_session_tree_filters_in_linear_time_by_the_clock`] backs it up
    /// for work that is not counted.
    #[test]
    fn a_ten_thousand_session_tree_filters_in_linear_time() {
        const SMALL: usize = SMALL_TREE;
        const LARGE: usize = LARGE_TREE;
        /// Linear work gives 16x and the n log n sorts a little more (about 25x with four
        /// folders); 40 leaves headroom for that and stays 6x below the 256x a quadratic
        /// implementation costs.
        const STEP_RATIO_LIMIT: f64 = 40.0;
        /// How many folders hold a given number of sessions.
        type FoldersFor = fn(usize) -> usize;
        /// The tree shapes to measure.
        const SHAPES: [(&str, FoldersFor); 2] = [
            ("many folders", |count| count / 25),
            ("four folders", |_| 4),
        ];

        /// Steps spent indexing `count` sessions in `folder_count` folders, and then showing
        /// the broad filter's rows.
        fn steps(count: usize, folder_count: usize) -> (u64, u64) {
            let (folders, sessions) = bulk_fixture(count, folder_count);
            let mut model = TreeModel::default();

            work::take();
            model.replace_all(folders, sessions);
            let indexed = work::take();
            assert_eq!(model.rows().len(), count + folder_count);

            work::take();
            model.set_filter("bulk");
            let rows = model.rows();
            let broad = work::take();
            assert_eq!(rows.len(), count + folder_count);
            (indexed, broad)
        }

        let ratio = |large: u64, small: u64| large as f64 / small.max(1) as f64;
        let mut failures = Vec::new();
        for (shape, folders_for) in SHAPES {
            let (small_indexed, small_broad) = steps(SMALL, folders_for(SMALL));
            let (large_indexed, large_broad) = steps(LARGE, folders_for(LARGE));
            assert!(
                small_indexed > 0 && small_broad > 0,
                "the step counter is wired into indexing and filtering"
            );
            let index_ratio = ratio(large_indexed, small_indexed);
            let broad_ratio = ratio(large_broad, small_broad);
            println!(
                "{shape}: index {small_indexed} -> {large_indexed} steps ({index_ratio:.1}x), broad filter {small_broad} -> {large_broad} steps ({broad_ratio:.1}x)"
            );
            if index_ratio >= STEP_RATIO_LIMIT || broad_ratio >= STEP_RATIO_LIMIT {
                failures.push(format!(
                    "{shape}: indexing {index_ratio:.1}x, broad filter {broad_ratio:.1}x"
                ));
            }
        }

        let (folders, sessions) = bulk_fixture(LARGE_TREE, 100);
        let mut model = TreeModel::default();
        model.replace_all(folders, sessions);
        model.set_filter("host-0420");
        assert_eq!(
            model.rows().len(),
            10 + 10,
            "10 sessions in 10 distinct folders"
        );

        assert!(
            failures.is_empty(),
            "16x the sessions cost far more than 16x the steps: {}",
            failures.join("; ")
        );
    }

    /// Backs up the step-count test for work it cannot see, such as a scan that is not counted.
    /// A wall-clock ratio is noisy on a loaded machine, so this only catches a blow-up and is
    /// built not to flake: small and large runs alternate (a load that lasts hits both), each
    /// size keeps its best of seven runs, the limit is 100x for a 16x gap (a quadratic scan
    /// costs about 256x), and the whole measurement may be retried twice before it fails.
    #[test]
    fn a_ten_thousand_session_tree_filters_in_linear_time_by_the_clock() {
        const RATIO_LIMIT: f64 = 100.0;
        const RUNS: usize = 7;
        const ATTEMPTS: usize = 3;

        fn timed(count: usize) -> (Duration, Duration) {
            let (folders, sessions) = bulk_fixture(count, count / 25);
            let mut model = TreeModel::default();

            let started = Instant::now();
            model.replace_all(folders, sessions);
            let indexed = started.elapsed();

            let started = Instant::now();
            model.set_filter("bulk");
            let rows = model.rows();
            let broad = started.elapsed();
            assert_eq!(rows.len(), count + count / 25);
            (indexed, broad)
        }

        let ratio = |large: Duration, small: Duration| {
            large.as_secs_f64() / small.max(Duration::from_millis(1)).as_secs_f64()
        };
        let mut last = String::new();
        for _ in 0..ATTEMPTS {
            let mut small = (Duration::MAX, Duration::MAX);
            let mut large = (Duration::MAX, Duration::MAX);
            for _ in 0..RUNS {
                let run = timed(SMALL_TREE);
                small = (small.0.min(run.0), small.1.min(run.1));
                let run = timed(LARGE_TREE);
                large = (large.0.min(run.0), large.1.min(run.1));
            }
            let index_ratio = ratio(large.0, small.0);
            let broad_ratio = ratio(large.1, small.1);
            last = format!(
                "indexing {:?} -> {:?} ({index_ratio:.1}x), broad filter {:?} -> {:?} ({broad_ratio:.1}x)",
                small.0, large.0, small.1, large.1
            );
            println!("{last}");
            if index_ratio < RATIO_LIMIT && broad_ratio < RATIO_LIMIT {
                return;
            }
        }
        panic!("16x the sessions cost far more than 16x the time in {ATTEMPTS} attempts: {last}");
    }

    #[test]
    fn a_step_moves_one_row_and_stops_at_both_ends() {
        assert_eq!(Step::Down.target(Some(0), 3), Some(1));
        assert_eq!(
            Step::Down.target(Some(2), 3),
            Some(2),
            "no wrap past the end"
        );
        assert_eq!(Step::Up.target(Some(2), 3), Some(1));
        assert_eq!(
            Step::Up.target(Some(0), 3),
            Some(0),
            "no wrap past the start"
        );
        assert_eq!(Step::First.target(Some(2), 3), Some(0));
        assert_eq!(Step::Last.target(Some(0), 3), Some(2));
        assert_eq!(
            Step::Down.target(Some(9), 3),
            Some(2),
            "a stale index is pulled back"
        );
    }

    #[test]
    fn a_step_without_a_current_row_starts_at_the_nearer_end() {
        assert_eq!(Step::Down.target(None, 4), Some(0));
        assert_eq!(Step::First.target(None, 4), Some(0));
        assert_eq!(Step::Up.target(None, 4), Some(3));
        assert_eq!(Step::Last.target(None, 4), Some(3));
        for step in [Step::Up, Step::Down, Step::First, Step::Last] {
            assert_eq!(step.target(Some(0), 0), None, "{step:?} on an empty list");
            assert_eq!(step.target(None, 0), None);
        }
    }

    #[test]
    fn the_parent_and_first_child_rows_follow_the_nesting() {
        let f = fixture();
        let rows = f.model.rows();
        let at = |node: NodeId| rows.iter().position(|row| row.node == node).expect("row");
        let lab = at(NodeId::Folder(f.lab.id));
        let core = at(NodeId::Folder(f.core.id));
        let edge = at(NodeId::Folder(f.edge.id));
        let sw1 = at(NodeId::Session(f.sw1.id));
        let sw2 = at(NodeId::Session(f.sw2.id));
        let cloud = at(NodeId::Folder(f.cloud.id));

        assert_eq!(
            parent_row(&rows, sw2),
            Some(core),
            "the nearest shallower row above"
        );
        assert_eq!(parent_row(&rows, sw1), Some(core));
        assert_eq!(
            parent_row(&rows, edge),
            Some(lab),
            "skips the deeper rows between"
        );
        assert_eq!(parent_row(&rows, core), Some(lab));
        assert_eq!(parent_row(&rows, lab), None, "top level has no parent");
        assert_eq!(parent_row(&rows, cloud), None);
        assert_eq!(parent_row(&rows, rows.len()), None);

        assert_eq!(first_child_row(&rows, lab), Some(lab + 1));
        assert_eq!(first_child_row(&rows, core), Some(sw1));
        assert_eq!(
            first_child_row(&rows, edge),
            None,
            "an empty folder has no child"
        );
        assert_eq!(first_child_row(&rows, sw1), None, "a session has none");
    }

    #[test]
    fn a_collapsed_folder_has_no_child_row_to_enter() {
        let mut f = fixture();
        f.model.toggle_collapsed(f.lab.id);
        let rows = f.model.rows();
        let lab = rows
            .iter()
            .position(|row| row.node == NodeId::Folder(f.lab.id))
            .expect("lab");
        assert_eq!(first_child_row(&rows, lab), None);
    }

    #[test]
    fn revealing_a_row_scrolls_the_least_that_shows_it() {
        // 24 px rows in a 100 px viewport scrolled to 48 show 48..148: rows 2 to 5 whole.
        let reveal = |index| reveal_offset(index, 24.0, 48.0, 100.0);
        assert_eq!(reveal(2), None, "the top row is fully in view");
        assert_eq!(reveal(5), None, "the last whole row (120..144) is in view");
        assert_eq!(reveal(1), Some(24.0), "above: its top becomes the offset");
        assert_eq!(reveal(0), Some(0.0));
        assert_eq!(
            reveal(6),
            Some(168.0 - 100.0),
            "below: its bottom meets the viewport's bottom"
        );
        assert_eq!(reveal(100), Some(100.0 * 24.0 + 24.0 - 100.0));
        assert_eq!(
            reveal_offset(3, 24.0, 0.0, 10.0),
            Some(72.0),
            "a viewport shorter than a row keeps the row's top in view"
        );
    }
}
