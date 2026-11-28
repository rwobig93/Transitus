//! The built-in highlight profiles: ordinary [`HighlightProfile`] values that ship inside the
//! program, expanded from a compact TOML source.
//!
//! A profile source (`builtin/<slug>.toml`) holds `slug`, `name`, `summary`, a `sample` of real
//! output and an ordered `[[rule]]` list. A rule is either `role` + `regex` + `note` or
//! `use = "<fragment id>"`, which pulls in a shared fragment from `builtin/fragments.toml`.
//! A [`Role`] stands for one fixed colour and style, so every built-in shares one palette.
//!
//! The registry names all twelve slugs up front with a pinned id each. A source without rules
//! is a stub: it has an id ([`id_of`]) but is not listed by [`all`].

use std::sync::OnceLock;

use serde::Deserialize;
use uuid::Uuid;

use crate::model::{HighlightProfile, HighlightProfileId, HighlightRule, Rgb, TextStyle};

/// A colour role of the built-in palette; one fixed foreground, background and style each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Fatal, panic, critical, kernel death.
    Crit,
    /// Errors, link down, denied.
    Err,
    /// Warnings, transitional or degraded states, configuration mode.
    Warn,
    /// Up, success, healthy, allowed.
    Ok,
    /// Notice, levels, methods, 3xx.
    Info,
    /// Authentication failures, attacks, probes.
    Sec,
    /// IPv4, IPv6.
    Addr,
    /// MAC addresses.
    Mac,
    /// Interface names, units, pids, ids.
    Id,
    /// Timestamps, debug.
    Muted,
    /// URLs, paths.
    Link,
}

const fn rgb(hex: u32) -> Rgb {
    Rgb {
        r: (hex >> 16) as u8,
        g: (hex >> 8) as u8,
        b: hex as u8,
    }
}

impl Role {
    pub const ALL: [Role; 11] = [
        Role::Crit,
        Role::Err,
        Role::Warn,
        Role::Ok,
        Role::Info,
        Role::Sec,
        Role::Addr,
        Role::Mac,
        Role::Id,
        Role::Muted,
        Role::Link,
    ];

    /// The lower-case word the sources use for this role.
    pub fn name(self) -> &'static str {
        match self {
            Role::Crit => "crit",
            Role::Err => "err",
            Role::Warn => "warn",
            Role::Ok => "ok",
            Role::Info => "info",
            Role::Sec => "sec",
            Role::Addr => "addr",
            Role::Mac => "mac",
            Role::Id => "id",
            Role::Muted => "muted",
            Role::Link => "link",
        }
    }

    /// The role called `name` in a source, if there is one.
    pub fn parse(name: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|role| role.name() == name)
    }

    pub fn fg(self) -> Rgb {
        rgb(match self {
            Role::Crit => 0xffffff,
            Role::Err => 0xdc3d43,
            Role::Warn => 0xa96f00,
            Role::Ok => 0x14895a,
            Role::Info => 0x3a78e0,
            Role::Sec => 0xd33f9c,
            Role::Addr => 0x0a8794,
            Role::Mac => 0xa24fc2,
            Role::Id => 0x7d68d4,
            Role::Muted => 0x7a8088,
            Role::Link => 0x3a78e0,
        })
    }

    pub fn bg(self) -> Option<Rgb> {
        match self {
            Role::Crit => Some(rgb(0xb3261e)),
            _ => None,
        }
    }

    pub fn style(self) -> TextStyle {
        match self {
            Role::Crit | Role::Err | Role::Sec => TextStyle::BOLD,
            Role::Warn | Role::Link => TextStyle::UNDERLINE,
            _ => TextStyle::empty(),
        }
    }

    fn rule(self, regex: &str) -> HighlightRule {
        HighlightRule {
            regex: regex.to_owned(),
            enabled: true,
            fg: Some(self.fg().into()),
            bg: self.bg().map(Into::into),
            style: self.style(),
            group: None,
        }
    }
}

/// A shared rule that several built-in profiles pull in with `use`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltinFragment {
    pub id: String,
    pub role: Role,
    pub regex: String,
    pub note: String,
}

/// One built-in highlight profile with what the picker and the documentation show about it.
#[derive(Clone, Debug, PartialEq)]
pub struct BuiltinHighlight {
    pub slug: &'static str,
    pub summary: String,
    pub sample: String,
    pub profile: HighlightProfile,
    /// The role of each rule, in rule order.
    pub roles: Vec<Role>,
    /// The note of each rule, in rule order.
    pub notes: Vec<String>,
}

/// A row of the registry: a slug that is kept for good, the name shown for it, its pinned
/// UUIDv5 id (namespace URL, name `urn:transitus:highlight:<slug>`) and its source.
struct Entry {
    slug: &'static str,
    name: &'static str,
    id: &'static str,
    source: &'static str,
}

impl Entry {
    #[expect(
        clippy::expect_used,
        reason = "registry ids are pinned literals covered by the registry tests"
    )]
    fn id(&self) -> HighlightProfileId {
        HighlightProfileId(Uuid::parse_str(self.id).expect("registry ids are valid UUIDs"))
    }
}

const REGISTRY: [Entry; 12] = [
    Entry {
        slug: "common",
        name: "Common",
        id: "5687d9d3-7497-5146-9db1-006d4c3e11ca",
        source: include_str!("builtin/common.toml"),
    },
    Entry {
        slug: "linux-servers",
        name: "Linux servers",
        id: "5c6d45b8-c318-5dbe-b92f-16f1be00487f",
        source: include_str!("builtin/linux-servers.toml"),
    },
    Entry {
        slug: "windows-servers",
        name: "Windows / PowerShell",
        id: "a90321e3-835a-56de-94eb-1e7f57ccb176",
        source: include_str!("builtin/windows-servers.toml"),
    },
    Entry {
        slug: "cisco",
        name: "Cisco IOS / NX-OS",
        id: "b0ab306d-96e6-5f0c-b406-c12120c1bd80",
        source: include_str!("builtin/cisco.toml"),
    },
    Entry {
        slug: "junos",
        name: "Juniper Junos",
        id: "0865b635-4bba-5fb0-b6d4-6744744eb46c",
        source: include_str!("builtin/junos.toml"),
    },
    Entry {
        slug: "network-gear",
        name: "Network gear (generic)",
        id: "ee131ba8-6212-591e-b0e3-b9b321324d4b",
        source: include_str!("builtin/network-gear.toml"),
    },
    Entry {
        slug: "firewall-security",
        name: "Firewall / security",
        id: "fc24fa78-9815-5f60-b94b-2f5fd5ebe358",
        source: include_str!("builtin/firewall-security.toml"),
    },
    Entry {
        slug: "databases",
        name: "Databases",
        id: "f5decd6c-63d9-536a-9c37-df62cde3ae27",
        source: include_str!("builtin/databases.toml"),
    },
    Entry {
        slug: "containers",
        name: "Docker / Kubernetes",
        id: "3a5d1aa1-ee84-5245-b5c0-5be32bfc304e",
        source: include_str!("builtin/containers.toml"),
    },
    Entry {
        slug: "web-servers",
        name: "Web servers",
        id: "750c600d-a158-5862-b790-a582d343f7ac",
        source: include_str!("builtin/web-servers.toml"),
    },
    Entry {
        slug: "serial-console",
        name: "Serial console / embedded",
        id: "575ede85-1857-5620-9a95-b9a66786521a",
        source: include_str!("builtin/serial-console.toml"),
    },
    Entry {
        slug: "app-logs",
        name: "Application logs / stack traces",
        id: "dfac03fc-ef40-546a-b99e-f768f9f2d7c6",
        source: include_str!("builtin/app-logs.toml"),
    },
];

const FRAGMENTS_SOURCE: &str = include_str!("builtin/fragments.toml");

/// Why a built-in source could not be expanded. The sources ship inside the program, so this
/// is a defect of the build, caught by the tests.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("{what}: {source}")]
    Toml {
        what: String,
        source: toml::de::Error,
    },
    #[error("{what}: unknown role {role:?}")]
    UnknownRole { what: String, role: String },
    #[error("{slug}: rule {index} uses unknown fragment {fragment:?}")]
    UnknownFragment {
        slug: String,
        index: usize,
        fragment: String,
    },
    #[error("{slug}: rule {index} needs either `use` or `role` and `regex`")]
    BadRule { slug: String, index: usize },
    #[error("{slug}: {field} {found:?} differs from the registry {expected:?}")]
    RegistryMismatch {
        slug: String,
        field: &'static str,
        found: String,
        expected: String,
    },
    #[error("duplicate fragment {0:?}")]
    DuplicateFragment(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FragmentFile {
    #[serde(default)]
    fragment: Vec<FragmentSource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FragmentSource {
    id: String,
    role: String,
    regex: String,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileSource {
    slug: String,
    name: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    sample: String,
    #[serde(default)]
    rule: Vec<RuleSource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSource {
    #[serde(rename = "use")]
    fragment: Option<String>,
    role: Option<String>,
    regex: Option<String>,
    note: Option<String>,
}

/// Everything the sources expand to: the fragments and the profiles that have rules.
pub struct Catalog {
    fragments: Vec<BuiltinFragment>,
    highlights: Vec<BuiltinHighlight>,
}

impl Catalog {
    /// Expands the shipped sources.
    fn load() -> Result<Self, LoadError> {
        let fragments = Self::parse_fragments(FRAGMENTS_SOURCE)?;
        let mut highlights = Vec::new();
        for entry in &REGISTRY {
            if let Some(highlight) = Self::parse_profile(entry, entry.source, &fragments)? {
                highlights.push(highlight);
            }
        }
        Ok(Self {
            fragments,
            highlights,
        })
    }

    fn parse_fragments(source: &str) -> Result<Vec<BuiltinFragment>, LoadError> {
        let file: FragmentFile = toml::from_str(source).map_err(|source| LoadError::Toml {
            what: "fragments".into(),
            source,
        })?;
        let mut fragments: Vec<BuiltinFragment> = Vec::with_capacity(file.fragment.len());
        for item in file.fragment {
            let role = Role::parse(&item.role).ok_or_else(|| LoadError::UnknownRole {
                what: format!("fragment {}", item.id),
                role: item.role.clone(),
            })?;
            if fragments.iter().any(|known| known.id == item.id) {
                return Err(LoadError::DuplicateFragment(item.id));
            }
            fragments.push(BuiltinFragment {
                id: item.id,
                role,
                regex: item.regex,
                note: item.note,
            });
        }
        Ok(fragments)
    }

    /// Expands `text`, the source of `entry`; `None` when it has no rules (a stub).
    fn parse_profile(
        entry: &Entry,
        text: &str,
        fragments: &[BuiltinFragment],
    ) -> Result<Option<BuiltinHighlight>, LoadError> {
        let source: ProfileSource = toml::from_str(text).map_err(|source| LoadError::Toml {
            what: entry.slug.into(),
            source,
        })?;
        for (field, found, expected) in [
            ("slug", &source.slug, entry.slug),
            ("name", &source.name, entry.name),
        ] {
            if found != expected {
                return Err(LoadError::RegistryMismatch {
                    slug: entry.slug.into(),
                    field,
                    found: found.clone(),
                    expected: expected.into(),
                });
            }
        }
        if source.rule.is_empty() {
            return Ok(None);
        }
        let mut rules = Vec::with_capacity(source.rule.len());
        let mut roles = Vec::with_capacity(source.rule.len());
        let mut notes = Vec::with_capacity(source.rule.len());
        for (index, rule) in source.rule.into_iter().enumerate() {
            let bad = || LoadError::BadRule {
                slug: entry.slug.into(),
                index,
            };
            let (role, regex, note) = match rule {
                RuleSource {
                    fragment: Some(id),
                    role: None,
                    regex: None,
                    note: None,
                } => {
                    let fragment =
                        fragments
                            .iter()
                            .find(|known| known.id == id)
                            .ok_or_else(|| LoadError::UnknownFragment {
                                slug: entry.slug.into(),
                                index,
                                fragment: id,
                            })?;
                    (fragment.role, fragment.regex.clone(), fragment.note.clone())
                }
                RuleSource {
                    fragment: None,
                    role: Some(role),
                    regex: Some(regex),
                    note,
                } => {
                    let role = Role::parse(&role).ok_or_else(|| LoadError::UnknownRole {
                        what: format!("{} rule {index}", entry.slug),
                        role,
                    })?;
                    (role, regex, note.unwrap_or_default())
                }
                _ => return Err(bad()),
            };
            rules.push(role.rule(&regex));
            roles.push(role);
            notes.push(note);
        }
        Ok(Some(BuiltinHighlight {
            slug: entry.slug,
            summary: source.summary,
            sample: source.sample,
            profile: HighlightProfile {
                id: entry.id(),
                name: entry.name.to_owned(),
                rules,
                schema_version: HighlightProfile::SCHEMA_VERSION,
            },
            roles,
            notes,
        }))
    }

    /// The expanded catalog, built once; the shipped sources are checked by the tests.
    fn shared() -> &'static Catalog {
        static CATALOG: OnceLock<Catalog> = OnceLock::new();
        CATALOG.get_or_init(|| {
            Catalog::load().unwrap_or_else(|err| panic!("built-in highlight sources: {err}"))
        })
    }
}

/// The built-in profiles that have rules, in registry order.
pub fn all() -> &'static [BuiltinHighlight] {
    &Catalog::shared().highlights
}

/// The built-in profile with `id`, if it has rules.
pub fn get(id: HighlightProfileId) -> Option<&'static BuiltinHighlight> {
    all().iter().find(|highlight| highlight.profile.id == id)
}

/// Whether `id` belongs to a built-in slug, stub or not, so those ids stay reserved.
pub fn is_builtin(id: HighlightProfileId) -> bool {
    REGISTRY.iter().any(|entry| entry.id() == id)
}

/// The pinned id of the built-in `slug`, for all twelve slugs.
pub fn id_of(slug: &str) -> Option<HighlightProfileId> {
    REGISTRY
        .iter()
        .find(|entry| entry.slug == slug)
        .map(Entry::id)
}

/// The shared fragments, so each can be checked on its own.
pub fn fragments() -> &'static [BuiltinFragment] {
    &Catalog::shared().fragments
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMON_USES: [&str; 16] = [
        "u-url",
        "u-winpath",
        "u-path",
        "s-kv-err",
        "s-kv-warn",
        "s-crit",
        "s-err",
        "s-warn",
        "s-ok",
        "s-info",
        "s-debug",
        "a-mac",
        "a-v6",
        "a-v4",
        "t-iso",
        "t-hms",
    ];

    const PINNED: [(&str, &str); 12] = [
        ("common", "5687d9d3-7497-5146-9db1-006d4c3e11ca"),
        ("linux-servers", "5c6d45b8-c318-5dbe-b92f-16f1be00487f"),
        ("windows-servers", "a90321e3-835a-56de-94eb-1e7f57ccb176"),
        ("cisco", "b0ab306d-96e6-5f0c-b406-c12120c1bd80"),
        ("junos", "0865b635-4bba-5fb0-b6d4-6744744eb46c"),
        ("network-gear", "ee131ba8-6212-591e-b0e3-b9b321324d4b"),
        ("firewall-security", "fc24fa78-9815-5f60-b94b-2f5fd5ebe358"),
        ("databases", "f5decd6c-63d9-536a-9c37-df62cde3ae27"),
        ("containers", "3a5d1aa1-ee84-5245-b5c0-5be32bfc304e"),
        ("web-servers", "750c600d-a158-5862-b790-a582d343f7ac"),
        ("serial-console", "575ede85-1857-5620-9a95-b9a66786521a"),
        ("app-logs", "dfac03fc-ef40-546a-b99e-f768f9f2d7c6"),
    ];

    fn common() -> &'static BuiltinHighlight {
        &all()[0]
    }

    /// Expands `text` as the source of a registry row named "Test", with one fragment `f`.
    fn expand(text: &str) -> Result<Option<BuiltinHighlight>, LoadError> {
        let row = Entry {
            slug: "test",
            name: "Test",
            id: "00000000-0000-5000-8000-000000000000",
            source: "",
        };
        let fragments = Catalog::parse_fragments(
            "[[fragment]]\nid = \"f\"\nrole = \"err\"\nregex = 'x'\nnote = 'n'\n",
        )?;
        Catalog::parse_profile(&row, text, &fragments)
    }
    #[test]
    fn ids_are_the_pinned_version_5_uuids() {
        assert_eq!(REGISTRY.len(), PINNED.len());
        for (entry, (slug, id)) in REGISTRY.iter().zip(PINNED) {
            assert_eq!(entry.slug, slug);
            assert_eq!(entry.id, id);
            let parsed = entry.id();
            assert_eq!(parsed.0.get_version_num(), 5, "{slug}");
            assert_eq!(id_of(slug), Some(parsed));
            assert!(is_builtin(parsed));
        }
        let mut ids: Vec<_> = REGISTRY.iter().map(Entry::id).map(|id| id.0).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 12);
        assert_eq!(id_of("nope"), None);
        assert!(!is_builtin(HighlightProfileId::random()));
    }

    #[test]
    fn registry_names_are_unique_and_the_stubs_match() {
        let mut slugs: Vec<_> = REGISTRY.iter().map(|e| e.slug).collect();
        let mut names: Vec<_> = REGISTRY.iter().map(|e| e.name).collect();
        slugs.sort();
        slugs.dedup();
        names.sort();
        names.dedup();
        assert_eq!(slugs.len(), 12);
        assert_eq!(names.len(), 12);
        let fragments = fragments();
        for entry in &REGISTRY {
            assert!(entry.name.chars().count() <= crate::profiles::MAX_NAME_CHARS);
            Catalog::parse_profile(entry, entry.source, fragments)
                .unwrap_or_else(|err| panic!("{err}"));
        }
    }

    #[test]
    fn a_name_or_slug_that_differs_from_the_registry_fails() {
        assert!(matches!(
            expand("slug = \"test\"\nname = \"Other\"\n"),
            Err(LoadError::RegistryMismatch { field: "name", .. })
        ));
        assert!(matches!(
            expand("slug = \"other\"\nname = \"Test\"\n"),
            Err(LoadError::RegistryMismatch { field: "slug", .. })
        ));
    }

    #[test]
    fn the_loader_rejects_unknown_roles_and_fragments() {
        let head = "slug = \"test\"\nname = \"Test\"\n[[rule]]\n";
        assert!(matches!(
            expand(&format!("{head}role = \"loud\"\nregex = 'x'\n")),
            Err(LoadError::UnknownRole { .. })
        ));
        assert!(matches!(
            expand(&format!("{head}use = \"nope\"\n")),
            Err(LoadError::UnknownFragment { .. })
        ));
        assert!(matches!(
            expand(&format!("{head}use = \"f\"\nregex = 'x'\n")),
            Err(LoadError::BadRule { .. })
        ));
        let built = expand(&format!("{head}use = \"f\"\n")).unwrap().unwrap();
        assert_eq!(built.roles, [Role::Err]);
        assert_eq!(built.notes, ["n"]);
        assert!(matches!(
            Catalog::parse_fragments("[[fragment]]\nid = \"f\"\nrole = \"loud\"\nregex = 'x'\n"),
            Err(LoadError::UnknownRole { .. })
        ));
    }
    #[test]
    fn a_profile_without_rules_is_hidden_but_keeps_its_id() {
        let row = Entry {
            slug: "stub",
            name: "Stub",
            id: "00000000-0000-5000-8000-000000000001",
            source: "",
        };
        let stub = Catalog::parse_profile(&row, "slug = \"stub\"\nname = \"Stub\"\n", fragments())
            .unwrap();
        assert!(stub.is_none());
        assert_eq!(row.id().0.get_version_num(), 5);
        assert!(get(row.id()).is_none());
        assert!(all().iter().all(|highlight| highlight.slug != "stub"));
    }

    #[test]
    fn common_expands_the_sixteen_fragments_in_order() {
        let common = common();
        assert_eq!(common.profile.name, "Common");
        assert_eq!(common.profile.id, id_of("common").unwrap());
        assert_eq!(common.profile.rules.len(), 16);
        assert_eq!(common.roles.len(), 16);
        assert_eq!(common.notes.len(), 16);
        assert!(!common.sample.is_empty());
        assert!(!common.summary.is_empty());
        assert_eq!(
            common.profile.schema_version,
            HighlightProfile::SCHEMA_VERSION
        );
        let allowed = TextStyle::BOLD | TextStyle::UNDERLINE | TextStyle::ITALIC;
        for ((rule, role), id) in common
            .profile
            .rules
            .iter()
            .zip(&common.roles)
            .zip(COMMON_USES)
        {
            let fragment = fragments().iter().find(|f| f.id == id).unwrap();
            assert_eq!(rule.regex, fragment.regex, "{id}");
            assert_eq!(*role, fragment.role, "{id}");
            assert!(rule.enabled && !rule.regex.is_empty(), "{id}");
            assert!(allowed.contains(rule.style), "{id}");
            assert_eq!(rule.fg, Some(role.fg().into()), "{id}");
            assert_eq!(rule.bg, role.bg().map(Into::into), "{id}");
            assert_eq!(rule.style, role.style(), "{id}");
        }
        assert_eq!(get(common.profile.id), Some(common));
    }

    #[test]
    fn the_palette_has_the_eleven_roles() {
        let expected: [(&str, u32, Option<u32>, TextStyle); 11] = [
            ("crit", 0xffffff, Some(0xb3261e), TextStyle::BOLD),
            ("err", 0xdc3d43, None, TextStyle::BOLD),
            ("warn", 0xa96f00, None, TextStyle::UNDERLINE),
            ("ok", 0x14895a, None, TextStyle::empty()),
            ("info", 0x3a78e0, None, TextStyle::empty()),
            ("sec", 0xd33f9c, None, TextStyle::BOLD),
            ("addr", 0x0a8794, None, TextStyle::empty()),
            ("mac", 0xa24fc2, None, TextStyle::empty()),
            ("id", 0x7d68d4, None, TextStyle::empty()),
            ("muted", 0x7a8088, None, TextStyle::empty()),
            ("link", 0x3a78e0, None, TextStyle::UNDERLINE),
        ];
        assert_eq!(Role::ALL.len(), expected.len());
        for (role, (name, fg, bg, style)) in Role::ALL.into_iter().zip(expected) {
            assert_eq!(role.name(), name);
            assert_eq!(Role::parse(name), Some(role));
            assert_eq!(role.fg(), rgb(fg), "{name}");
            assert_eq!(role.bg(), bg.map(rgb), "{name}");
            assert_eq!(role.style(), style, "{name}");
        }
        assert_eq!(Role::parse("loud"), None);
    }

    #[test]
    fn common_survives_toml_and_json() {
        let profile = &common().profile;
        let text = toml::to_string(profile).unwrap();
        assert_eq!(&toml::from_str::<HighlightProfile>(&text).unwrap(), profile);
        let json = serde_json::to_string(profile).unwrap();
        assert_eq!(
            &serde_json::from_str::<HighlightProfile>(&json).unwrap(),
            profile
        );
    }

    #[test]
    fn fragments_follow_the_pattern_conventions() {
        assert_eq!(fragments().len(), 41);
        for fragment in fragments() {
            let regex = &fragment.regex;
            assert!(!regex.contains('\''), "{}", fragment.id);
            if regex.contains("\\b") {
                assert!(
                    regex.starts_with("(?-u)")
                        || regex.starts_with("(?i-u)")
                        || regex.contains("(?-u:\\b)"),
                    "{}",
                    fragment.id
                );
            }
        }
    }
}
