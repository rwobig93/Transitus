use transitus_core::model::{InlineAlgorithms, InlineCompression};

use crate::error::Result;

use super::pattern::{Budget, Pattern};

/// The algorithm lists `ssh_config` can set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AlgorithmKind {
    Kex,
    HostKey,
    Cipher,
    Mac,
}

/// The names Transitus's catalog knows for one list. A copy of `transitus-ssh`'s catalog, which
/// the import crate cannot depend on (it would pull the whole SSH stack into the importers and
/// their fuzz build); the tests of this crate compare the two so they cannot drift apart.
pub(super) struct Table {
    /// The built-in "Modern" profile's list, in preference order: what `+`, `-` and `^` edit.
    pub(super) defaults: &'static [&'static str],
    /// Other modern names a list may name.
    pub(super) extra: &'static [&'static str],
    /// Legacy names, which an import never enables: listed so the catalog comparison can tell
    /// them from names this table is missing.
    #[cfg(test)]
    pub(super) legacy: &'static [&'static str],
}

impl AlgorithmKind {
    #[cfg(test)]
    pub(super) const ALL: [Self; 4] = [Self::Kex, Self::HostKey, Self::Cipher, Self::Mac];

    pub(super) fn table(self) -> &'static Table {
        match self {
            Self::Kex => &Table {
                defaults: &[
                    "mlkem768x25519-sha256",
                    "curve25519-sha256",
                    "curve25519-sha256@libssh.org",
                    "ecdh-sha2-nistp256",
                    "ecdh-sha2-nistp384",
                    "ecdh-sha2-nistp521",
                    "diffie-hellman-group-exchange-sha256",
                    "diffie-hellman-group16-sha512",
                    "diffie-hellman-group18-sha512",
                    "diffie-hellman-group14-sha256",
                ],
                extra: &[
                    "diffie-hellman-group15-sha512",
                    "diffie-hellman-group17-sha512",
                ],
                #[cfg(test)]
                legacy: &[
                    "diffie-hellman-group-exchange-sha1",
                    "diffie-hellman-group14-sha1",
                    "diffie-hellman-group1-sha1",
                ],
            },
            Self::HostKey => &Table {
                defaults: &[
                    "ssh-ed25519-cert-v01@openssh.com",
                    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
                    "rsa-sha2-512-cert-v01@openssh.com",
                    "rsa-sha2-256-cert-v01@openssh.com",
                    "ssh-ed25519",
                    "ecdsa-sha2-nistp256",
                    "ecdsa-sha2-nistp384",
                    "ecdsa-sha2-nistp521",
                    "rsa-sha2-512",
                    "rsa-sha2-256",
                ],
                extra: &[],
                #[cfg(test)]
                legacy: &["ssh-rsa", "ssh-rsa-cert-v01@openssh.com"],
            },
            Self::Cipher => &Table {
                defaults: &[
                    "chacha20-poly1305@openssh.com",
                    "aes256-gcm@openssh.com",
                    "aes128-gcm@openssh.com",
                    "aes256-ctr",
                    "aes192-ctr",
                    "aes128-ctr",
                ],
                extra: &[],
                #[cfg(test)]
                legacy: &["aes256-cbc", "aes192-cbc", "aes128-cbc", "3des-cbc"],
            },
            Self::Mac => &Table {
                defaults: &[
                    "hmac-sha2-512-etm@openssh.com",
                    "hmac-sha2-256-etm@openssh.com",
                    "hmac-sha2-512",
                    "hmac-sha2-256",
                ],
                extra: &[],
                #[cfg(test)]
                legacy: &["hmac-sha1-etm@openssh.com", "hmac-sha1"],
            },
        }
    }

    fn is_modern(self, name: &str) -> bool {
        let table = self.table();
        table.defaults.contains(&name) || table.extra.contains(&name)
    }

    fn defaults(self) -> Vec<String> {
        self.table()
            .defaults
            .iter()
            .map(|name| (*name).to_owned())
            .collect()
    }
}

/// One algorithm list as `ssh_config` wrote it, reduced to what Transitus offers.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct NameList {
    pub(super) names: Vec<String>,
    /// A name was left out: legacy, unknown to Transitus, or a removal that emptied the list.
    pub(super) reduced: bool,
}

impl NameList {
    /// Reads `value`: a plain list replaces the defaults, `+` appends to them, `^` puts names
    /// first and `-` removes names (wildcards allowed). Names that are legacy or unknown are
    /// dropped, never enabled, and make the result [`reduced`](Self::reduced).
    pub(super) fn parse(kind: AlgorithmKind, value: &str, budget: &mut Budget) -> Result<Self> {
        let (operator, body) = match value.chars().next() {
            Some(c @ ('+' | '-' | '^')) => (Some(c), &value[1..]),
            _ => (None, value),
        };
        let given: Vec<&str> = body.split(',').filter(|name| !name.is_empty()).collect();
        budget.charge(given.len() as u64)?;
        let mut reduced = false;
        let mut list = Vec::new();
        if operator == Some('-') {
            list = kind.defaults();
            for name in given {
                let pattern = Pattern::exact(name);
                let mut kept = Vec::with_capacity(list.len());
                for existing in list {
                    if !pattern.matches(&existing, budget)? {
                        kept.push(existing);
                    }
                }
                list = kept;
            }
        } else {
            for name in given {
                if !kind.is_modern(name) {
                    reduced = true;
                } else if !list.iter().any(|known| known == name) {
                    list.push(name.to_owned());
                }
            }
            match operator {
                Some('+') => {
                    let mut all = kind.defaults();
                    list.retain(|name| !all.contains(name));
                    all.extend(list);
                    list = all;
                }
                Some('^') => {
                    let mut rest = kind.defaults();
                    rest.retain(|name| !list.contains(name));
                    list.extend(rest);
                }
                _ => {}
            }
        }
        if list.is_empty() {
            reduced = true;
        }
        Ok(Self {
            names: list,
            reduced,
        })
    }
}

/// The lists a host's configuration chose, ready to become a session's inline algorithms.
#[derive(Debug, Default)]
pub(super) struct AlgorithmChoice {
    lists: [Option<Vec<String>>; 4],
}

impl AlgorithmChoice {
    pub(super) fn set(&mut self, kind: AlgorithmKind, names: Vec<String>) {
        self.lists[kind as usize] = Some(names);
    }

    /// The override for a session, with every list the file did not choose filled from the
    /// Modern profile (an override needs all four). `None` when nothing was chosen and
    /// compression is off.
    pub(super) fn inline(mut self, compression: bool) -> Option<InlineAlgorithms> {
        if compression || self.lists.iter().any(Option::is_some) {
            let mut take = |kind: AlgorithmKind| {
                self.lists[kind as usize]
                    .take()
                    .unwrap_or_else(|| kind.defaults())
            };
            Some(InlineAlgorithms {
                kex: take(AlgorithmKind::Kex),
                host_key_algorithms: take(AlgorithmKind::HostKey),
                ciphers: take(AlgorithmKind::Cipher),
                macs: take(AlgorithmKind::Mac),
                compression: if compression {
                    InlineCompression::Both
                } else {
                    InlineCompression::None
                },
                allow_legacy: false,
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(kind: AlgorithmKind, value: &str) -> NameList {
        NameList::parse(kind, value, &mut Budget::new(1_000_000)).expect("budget")
    }

    fn names(list: &NameList) -> Vec<&str> {
        list.names.iter().map(String::as_str).collect()
    }

    #[test]
    fn a_plain_list_replaces_the_defaults_in_the_order_given() {
        let list = parse(
            AlgorithmKind::Cipher,
            "aes128-ctr,chacha20-poly1305@openssh.com",
        );
        assert_eq!(
            names(&list),
            ["aes128-ctr", "chacha20-poly1305@openssh.com"]
        );
        assert!(!list.reduced);
    }

    #[test]
    fn legacy_and_unknown_names_are_dropped_and_flagged() {
        let list = parse(AlgorithmKind::Cipher, "aes256-cbc,aes256-ctr,rot13");
        assert_eq!(names(&list), ["aes256-ctr"]);
        assert!(list.reduced);
        let triple = parse(AlgorithmKind::Cipher, "3des-cbc");
        assert!(triple.names.is_empty() && triple.reduced);
        let appended = parse(AlgorithmKind::Cipher, "+3des-cbc");
        assert_eq!(appended.names, AlgorithmKind::Cipher.defaults());
        assert!(appended.reduced);
        let only_legacy = parse(AlgorithmKind::Kex, "diffie-hellman-group1-sha1");
        assert!(only_legacy.names.is_empty() && only_legacy.reduced);
    }

    #[test]
    fn plus_appends_minus_removes_and_caret_prepends() {
        let plus = parse(AlgorithmKind::Kex, "+diffie-hellman-group15-sha512");
        let mut expected = AlgorithmKind::Kex.defaults();
        expected.push("diffie-hellman-group15-sha512".into());
        assert_eq!(plus.names, expected);
        assert!(!plus.reduced);

        let minus = parse(AlgorithmKind::Mac, "-hmac-sha2-512*");
        assert_eq!(
            names(&minus),
            ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]
        );

        let caret = parse(AlgorithmKind::Cipher, "^aes128-ctr");
        assert_eq!(caret.names[0], "aes128-ctr");
        assert_eq!(caret.names.len(), 6, "moved, not duplicated");
        assert_eq!(caret.names[1], "chacha20-poly1305@openssh.com");
    }

    #[test]
    fn plus_does_not_enable_legacy_names() {
        let plus = parse(AlgorithmKind::Kex, "+diffie-hellman-group14-sha1");
        assert_eq!(plus.names, AlgorithmKind::Kex.defaults());
        assert!(plus.reduced);
    }

    #[test]
    fn removing_everything_leaves_nothing_to_override() {
        let none = parse(AlgorithmKind::Mac, "-*");
        assert!(none.names.is_empty() && none.reduced);
    }

    #[test]
    fn the_override_fills_unchosen_lists_from_the_modern_profile() {
        assert!(AlgorithmChoice::default().inline(false).is_none());
        let mut choice = AlgorithmChoice::default();
        choice.set(AlgorithmKind::Cipher, vec!["aes128-ctr".into()]);
        let inline = choice.inline(true).expect("chosen");
        assert_eq!(inline.ciphers, ["aes128-ctr"]);
        assert_eq!(inline.kex, AlgorithmKind::Kex.defaults());
        assert_eq!(inline.macs, AlgorithmKind::Mac.defaults());
        assert_eq!(inline.compression, InlineCompression::Both);
        assert!(!inline.allow_legacy);
        let compression_only = AlgorithmChoice::default()
            .inline(true)
            .expect("compression");
        assert_eq!(
            compression_only.host_key_algorithms,
            AlgorithmKind::HostKey.defaults()
        );
    }

    mod catalog {
        use std::collections::BTreeSet;

        use transitus_ssh::algorithms::{AlgorithmCatalog, AlgorithmKind as Catalog};
        use transitus_ssh::profile::AlgorithmProfile;

        use super::*;

        fn ours(kind: AlgorithmKind) -> (Catalog, Vec<String>) {
            let catalog = match kind {
                AlgorithmKind::Kex => Catalog::Kex,
                AlgorithmKind::HostKey => Catalog::HostKey,
                AlgorithmKind::Cipher => Catalog::Cipher,
                AlgorithmKind::Mac => Catalog::Mac,
            };
            (catalog, kind.defaults())
        }

        #[test]
        fn the_tables_match_the_ssh_catalog() {
            for kind in AlgorithmKind::ALL {
                let (catalog, _) = ours(kind);
                let table = kind.table();
                let modern: BTreeSet<&str> =
                    table.defaults.iter().chain(table.extra).copied().collect();
                let legacy: BTreeSet<&str> = table.legacy.iter().copied().collect();
                let theirs = AlgorithmCatalog::of_kind(catalog);
                let their_modern: BTreeSet<&str> = theirs
                    .iter()
                    .filter(|info| !info.is_legacy())
                    .map(|info| info.name)
                    .collect();
                let their_legacy: BTreeSet<&str> = theirs
                    .iter()
                    .filter(|info| info.is_legacy())
                    .map(|info| info.name)
                    .collect();
                assert_eq!(modern, their_modern, "{kind:?} modern names");
                assert_eq!(legacy, their_legacy, "{kind:?} legacy names");
            }
        }

        #[test]
        fn the_defaults_are_the_modern_profile() {
            let modern = AlgorithmProfile::modern().to_core();
            assert_eq!(AlgorithmKind::Kex.defaults(), modern.kex);
            assert_eq!(
                AlgorithmKind::HostKey.defaults(),
                modern.host_key_algorithms
            );
            assert_eq!(AlgorithmKind::Cipher.defaults(), modern.ciphers);
            assert_eq!(AlgorithmKind::Mac.defaults(), modern.macs);
        }
    }
}
