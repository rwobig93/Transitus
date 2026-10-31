//! Folder completion for the path boxes of the two panes: which folder a typed path asks about
//! ([`PathStyle::split`]), the folder names last listed for it ([`PathCompletion`]) and the
//! entries the drop-down offers ([`PathStyle::offers`]).
//!
//! The pane's own listing answers for the folder it shows; any other folder is listed on demand,
//! one listing at a time per pane, so a slow mount or server cannot pile up work.

use std::fmt;

use transitus_ssh::transfer::paths::display_safe;

use super::browser::Side;

/// The longest path typed into a box that is still completed, in bytes.
const MAX_INPUT: usize = 4096;
/// Most entries the drop-down offers.
const MAX_OFFERED: usize = 50;
/// Most folder names one listing keeps.
pub(super) const MAX_NAMES: usize = 1000;

/// How the paths of a pane are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathStyle {
    /// `/` only; an absolute path starts with `/`, anything else is relative to the pane folder.
    Posix,
    /// `\` or `/` between names, drive letters, names compared ignoring case. UNC and device
    /// paths are not completed.
    Windows,
}

impl PathStyle {
    /// The style of the pane on `side`: the server's is always POSIX.
    pub fn of(side: Side) -> Self {
        match side {
            Side::Local if cfg!(windows) => Self::Windows,
            Side::Local | Side::Remote => Self::Posix,
        }
    }

    fn separator(self) -> char {
        match self {
            Self::Posix => '/',
            Self::Windows => '\\',
        }
    }

    fn join(self, base: &str, relative: &str) -> String {
        if relative.is_empty() {
            base.to_owned()
        } else if base.ends_with(self.separator()) {
            format!("{base}{relative}")
        } else {
            format!("{base}{}{relative}", self.separator())
        }
    }

    /// The folder `input` asks about, or `None` when it is not completed: empty, long, holding a
    /// control character, relative to a pane that shows no folder yet, or of a form this style
    /// does not complete. `base` is the folder the pane shows.
    pub fn split(self, input: &str, base: &str) -> Option<Split> {
        let input = input.trim();
        if input.is_empty() || input.len() > MAX_INPUT || input.chars().any(char::is_control) {
            return None;
        }
        match self {
            Self::Posix => self.split_posix(input, base),
            Self::Windows => self.split_windows(&input.replace('/', "\\"), base),
        }
    }

    fn split_posix(self, input: &str, base: &str) -> Option<Split> {
        let (head, prefix) = input.split_at(input.rfind('/').map_or(0, |at| at + 1));
        let folder = head.trim_end_matches('/');
        let dir = if head.starts_with('/') {
            String::from(if folder.is_empty() { "/" } else { folder })
        } else if base.is_empty() {
            return None;
        } else {
            self.join(base, folder)
        };
        Some(Split::new(dir, head, prefix))
    }

    fn split_windows(self, input: &str, base: &str) -> Option<Split> {
        if input.starts_with('\\') {
            return None;
        }
        let bytes = input.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let drive = &input[..2];
            return match &input[2..] {
                "" => Some(Split::new(format!("{drive}\\"), &format!("{drive}\\"), "")),
                rest if rest.starts_with('\\') => {
                    let (head, prefix) = input.split_at(input.rfind('\\')? + 1);
                    let folder = head.trim_end_matches('\\');
                    let dir = if folder.len() == 2 { head } else { folder };
                    Some(Split::new(dir.to_owned(), head, prefix))
                }
                _ => None,
            };
        }
        if base.is_empty() {
            return None;
        }
        let (head, prefix) = input.split_at(input.rfind('\\').map_or(0, |at| at + 1));
        Some(Split::new(
            self.join(base, head.trim_end_matches('\\')),
            head,
            prefix,
        ))
    }

    /// The entries to offer for `split` among the `names` of its folder: the names that start
    /// with the typed prefix, case first and then, where names ignore case, the other cases,
    /// each group in name order and at most [`MAX_OFFERED`] in all.
    pub fn offers<'a>(
        self,
        split: &Split,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Vec<Completion> {
        let folded = split.prefix.to_lowercase();
        let (mut exact, mut other) = (Vec::new(), Vec::new());
        for name in names.into_iter().filter(|name| self.is_offered(name)) {
            if name.starts_with(&split.prefix) {
                exact.push(name);
            } else if self == Self::Windows && name.to_lowercase().starts_with(&folded) {
                other.push(name);
            }
        }
        exact.truncate(MAX_NAMES);
        other.truncate(MAX_NAMES);
        exact.sort_unstable();
        other.sort_unstable_by_key(|name| name.to_lowercase());
        exact
            .into_iter()
            .chain(other)
            .take(MAX_OFFERED)
            .map(|name| Completion {
                label: format!("{}{}", display_safe(name), self.separator()),
                path: format!("{}{name}{}", split.head, self.separator()),
            })
            .collect()
    }

    fn is_offered(self, name: &str) -> bool {
        !(name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']))
            && !(self == Self::Windows && name.contains('\\'))
    }
}

/// What a typed path asks about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split {
    /// The folder to list.
    pub dir: String,
    /// The typed text up to and including its last separator; a picked name goes after it.
    pub head: String,
    /// The typed start of the name being completed.
    pub prefix: String,
}

impl Split {
    fn new(dir: String, head: &str, prefix: &str) -> Self {
        Self {
            dir,
            head: head.to_owned(),
            prefix: prefix.to_owned(),
        }
    }
}

/// One entry of the drop-down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    /// What is shown: the folder's name made safe to show, and a separator.
    label: String,
    /// What picking it puts in the box: the typed folder, the real name and a separator.
    pub path: String,
}

impl fmt::Display for Completion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// The folder names last listed for one pane's box, and the listing that is under way.
#[derive(Debug, Default)]
pub struct PathCompletion {
    listed: Option<(String, Vec<String>)>,
    in_flight: Option<InFlight>,
    tickets: u64,
}

#[derive(Debug)]
struct InFlight {
    ticket: u64,
    /// The folder changed since it started, so its answer is not kept.
    discard: bool,
}

impl PathCompletion {
    /// The folder names last listed for `dir`.
    pub fn names_of(&self, dir: &str) -> Option<&[String]> {
        self.listed
            .as_ref()
            .filter(|(listed, _)| listed == dir)
            .map(|(_, names)| names.as_slice())
    }

    /// Forgets what was listed (a load or a change of the pane's folder); a listing under way
    /// still ends its turn, but its answer is dropped.
    pub fn clear(&mut self) {
        self.listed = None;
        if let Some(listing) = &mut self.in_flight {
            listing.discard = true;
        }
    }

    /// The ticket of a listing of `dir` that may start now: `None` when `dir` is already listed
    /// or another listing is still under way (the caller asks again when it ends).
    pub fn begin(&mut self, dir: &str) -> Option<u64> {
        if self.in_flight.is_some() || self.names_of(dir).is_some() {
            return None;
        }
        self.tickets += 1;
        self.in_flight = Some(InFlight {
            ticket: self.tickets,
            discard: false,
        });
        Some(self.tickets)
    }

    /// Takes the answer of the listing `ticket`; false when it is not the one under way.
    pub fn finish(&mut self, ticket: u64, dir: String, names: Vec<String>) -> bool {
        let Some(listing) = self.in_flight.take_if(|listing| listing.ticket == ticket) else {
            return false;
        };
        if !listing.discard {
            self.listed = Some((dir, names));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(style: PathStyle, input: &str, base: &str) -> Option<(String, String, String)> {
        style
            .split(input, base)
            .map(|split| (split.dir, split.head, split.prefix))
    }

    fn parts(dir: &str, head: &str, prefix: &str) -> Option<(String, String, String)> {
        Some((dir.to_owned(), head.to_owned(), prefix.to_owned()))
    }

    fn picks(style: PathStyle, input: &str, names: &[&str]) -> Vec<(String, String)> {
        let split = style.split(input, "/base").expect("completed");
        style
            .offers(&split, names.iter().copied())
            .into_iter()
            .map(|c| (c.to_string(), c.path))
            .collect()
    }

    #[test]
    fn posix_paths_split_into_the_folder_to_list_and_the_typed_start_of_a_name() {
        let posix = |input| split(PathStyle::Posix, input, "/srv/here");

        assert_eq!(posix("/var/lo"), parts("/var", "/var/", "lo"));
        assert_eq!(posix("/var/"), parts("/var", "/var/", ""));
        assert_eq!(posix("/"), parts("/", "/", ""));
        assert_eq!(posix("/v"), parts("/", "/", "v"));
        assert_eq!(posix("rel/x"), parts("/srv/here/rel", "rel/", "x"));
        assert_eq!(posix("x"), parts("/srv/here", "", "x"));
        assert_eq!(posix("  /var/lo  "), parts("/var", "/var/", "lo"));
        assert_eq!(
            posix("~/x"),
            parts("/srv/here/~", "~/", "x"),
            "no expansion"
        );
        assert_eq!(posix(""), None);
        assert_eq!(posix("   "), None);
        assert_eq!(posix("/a\nb"), None);
        assert_eq!(posix(&format!("/{}", "a".repeat(MAX_INPUT))), None);
        assert_eq!(
            split(PathStyle::Posix, "x", ""),
            None,
            "no folder to be relative to"
        );
    }

    #[test]
    fn windows_paths_accept_both_separators_and_drive_forms() {
        let windows = |input| split(PathStyle::Windows, input, r"C:\Work");

        assert_eq!(
            windows(r"C:\Users\a"),
            parts(r"C:\Users", r"C:\Users\", "a")
        );
        assert_eq!(windows("C:/Users/"), parts(r"C:\Users", r"C:\Users\", ""));
        assert_eq!(windows("C:"), parts(r"C:\", r"C:\", ""));
        assert_eq!(windows(r"C:\"), parts(r"C:\", r"C:\", ""));
        assert_eq!(windows(r"d:\x"), parts(r"d:\", r"d:\", "x"));
        assert_eq!(windows(r"rel\x"), parts(r"C:\Work\rel", r"rel\", "x"));
        assert_eq!(windows("x"), parts(r"C:\Work", "", "x"));
        assert_eq!(windows(r"\\srv\sh"), None, "UNC");
        assert_eq!(windows("//srv/sh"), None, "UNC with slashes");
        assert_eq!(windows(r"\\?\C:\x"), None, "device path");
        assert_eq!(windows(r"\rooted"), None);
        assert_eq!(windows("C:rel"), None, "drive relative");
        assert_eq!(split(PathStyle::Windows, "x", ""), None);
    }

    #[test]
    fn offers_are_the_names_with_the_prefix_in_order_and_picking_keeps_the_typed_start() {
        let found = picks(
            PathStyle::Posix,
            "/etc/s",
            &["ssl", "ssh", "skel", "pam.d", "Sudo", "s"],
        );

        assert_eq!(
            found,
            [
                ("s/".to_owned(), "/etc/s/".to_owned()),
                ("skel/".to_owned(), "/etc/skel/".to_owned()),
                ("ssh/".to_owned(), "/etc/ssh/".to_owned()),
                ("ssl/".to_owned(), "/etc/ssl/".to_owned()),
            ],
            "case matters on a server"
        );
        let relative = picks(PathStyle::Posix, "ab", &["abc"]);
        assert_eq!(relative, [("abc/".to_owned(), "abc/".to_owned())]);
    }

    #[test]
    fn windows_offers_ignore_case_but_list_an_exact_case_match_first() {
        let found = picks(
            PathStyle::Windows,
            r"C:\us",
            &["users", "Users", "uSB", "x"],
        );

        assert_eq!(
            found
                .iter()
                .map(|(label, _)| label.as_str())
                .collect::<Vec<_>>(),
            [r"users\", r"uSB\", r"Users\"]
        );
        assert_eq!(found[2].1, r"C:\Users\", "the real name is picked");
    }

    #[test]
    fn the_dots_and_names_with_a_separator_are_never_offered_and_the_list_is_capped() {
        let found = picks(PathStyle::Posix, "/", &[".", "..", "", "a/b", "ok"]);
        assert_eq!(found, [("ok/".to_owned(), "/ok/".to_owned())]);
        let windows = picks(PathStyle::Windows, "C:", &[r"a\b", "ok"]);
        assert_eq!(windows.len(), 1);

        let many: Vec<String> = (0..120).map(|i| format!("d{i:03}")).collect();
        let found = picks(
            PathStyle::Posix,
            "/",
            &many.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        assert_eq!(found.len(), MAX_OFFERED);
        assert_eq!(found[0].0, "d000/");
    }

    #[test]
    fn a_hostile_name_is_made_safe_in_the_label_but_picked_as_it_is() {
        let found = picks(PathStyle::Posix, "/", &["\u{1b}[31mred", "a\nb"]);

        assert_eq!(found.len(), 2);
        for (label, path) in &found {
            assert!(!label.chars().any(char::is_control), "{label:?}");
            assert!(path.chars().any(char::is_control), "{path:?}");
        }
        assert_eq!(found[0].1, "/\u{1b}[31mred/");
    }

    #[test]
    fn one_listing_runs_at_a_time_and_a_changed_folder_drops_its_answer() {
        let mut completion = PathCompletion::default();
        let first = completion.begin("/a").expect("starts");
        assert_eq!(completion.begin("/b"), None, "one at a time");

        assert!(
            !completion.finish(first + 1, "/a".to_owned(), vec![]),
            "wrong ticket"
        );
        assert!(completion.finish(first, "/a".to_owned(), vec!["x".to_owned()]));
        assert_eq!(completion.names_of("/a"), Some(&["x".to_owned()][..]));
        assert_eq!(completion.begin("/a"), None, "already listed");

        let second = completion.begin("/b").expect("starts");
        completion.clear();
        assert_eq!(completion.names_of("/a"), None);
        assert_eq!(
            completion.begin("/b"),
            None,
            "still in flight after a clear"
        );
        assert!(completion.finish(second, "/b".to_owned(), vec!["y".to_owned()]));
        assert_eq!(completion.names_of("/b"), None, "its answer was dropped");
        assert!(completion.begin("/b").is_some());
    }
}
