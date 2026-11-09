//! Which tab a library script acts on, read from its manifest, so a button bar can grey out the
//! buttons of scripts the focused tab cannot serve.
//!
//! The answer is a hint, never a gate: a script whose manifest cannot be read, or that is not
//! known, is treated as able to run, and a run that cannot act on its tab still reports why.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::SystemTime;

use transitus_script::host::{EngineRegistry, LoadedGrants, Script, ScriptGrants};
use transitus_script::rpc::Scope;

use super::caps::ScriptCaps;

/// What a script needs of the tab a button run is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptTabNeeds {
    /// No tab scope: the script does not act on a tab of its own.
    None,
    /// `tabs:read`, `tabs:write` or `tabs:exec` without `tabs:any`: the script acts on the tab
    /// it is bound to. `local` is whether that tab may be a local shell.
    Bound { local: bool },
    /// `tabs:any`: the script picks its tabs itself.
    Any,
}

impl ScriptTabNeeds {
    /// The needs of a script granted `scopes`.
    pub fn of_scopes(scopes: &[Scope]) -> Self {
        let has = |scope| scopes.contains(&scope);
        if has(Scope::TabsAny) {
            Self::Any
        } else if has(Scope::TabsRead) || has(Scope::TabsWrite) || has(Scope::TabsExec) {
            Self::Bound {
                // Reading a local shell tab needs no `tabs:local`; typing into one does.
                local: has(Scope::TabsLocal) || !(has(Scope::TabsWrite) || has(Scope::TabsExec)),
            }
        } else {
            Self::None
        }
    }
}

/// The needs of the scripts that could be read, by script name.
#[derive(Clone, Debug, Default)]
pub struct TabNeeds {
    by_script: HashMap<String, ScriptTabNeeds>,
}

impl TabNeeds {
    #[cfg(test)]
    pub fn from_needs(scripts: impl IntoIterator<Item = (String, ScriptTabNeeds)>) -> Self {
        Self {
            by_script: scripts.into_iter().collect(),
        }
    }

    /// The needs of script `name`; `None` when they are not known.
    pub fn of(&self, name: &str) -> Option<ScriptTabNeeds> {
        self.by_script.get(name).copied()
    }
}

/// What a script file read to, and the modification times of the files it depends on.
struct ReadNeeds {
    stamp: Stamp,
    needs: Option<ScriptTabNeeds>,
}

impl ReadNeeds {
    /// A script whose file was not found; never trusted by its stamp.
    fn unknown() -> Self {
        Self {
            stamp: Stamp {
                script: None,
                grants: None,
            },
            needs: None,
        }
    }
}

/// The modification times a read depends on: the script and the grants file that may grant a
/// script without a manifest.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    script: Option<SystemTime>,
    grants: Option<SystemTime>,
}

impl Stamp {
    fn of(script: &std::path::Path, grants: Option<&ScriptGrants>) -> Self {
        let modified = |path: &std::path::Path| {
            std::fs::metadata(path)
                .and_then(|meta| meta.modified())
                .ok()
        };
        Self {
            script: modified(script),
            grants: grants.and_then(|grants| modified(grants.file())),
        }
    }

    /// Whether a read made at this stamp is still current: a file that could not be stat-ed is
    /// never trusted.
    fn trusts(self, earlier: Self) -> bool {
        self.script.is_some() && self == earlier
    }
}

/// Reads the tab needs of the library scripts. A read is kept for as long as the library
/// generation it was made in lasts; a new generation reads a file again only when it or the
/// grants file changed.
#[derive(Default)]
pub struct TabNeedsCache {
    read: HashMap<String, ReadNeeds>,
    generation: Option<u64>,
}

impl TabNeedsCache {
    /// The needs of the scripts `names`, whose files `resolve` finds; a script whose manifest
    /// cannot be read or whose engine is not known is left out. Within one `generation` a name
    /// read before is answered without touching the disk.
    pub fn scan(
        &mut self,
        registry: &EngineRegistry,
        grants: Option<&ScriptGrants>,
        generation: u64,
        names: &[String],
        resolve: impl Fn(&str) -> Option<PathBuf>,
    ) -> TabNeeds {
        let current = self.generation == Some(generation);
        let mut read = HashMap::new();
        let mut loaded: Option<LoadedGrants> = None;
        for name in names {
            let known = self.read.remove(name);
            let entry = match known {
                Some(known) if current => known,
                known => {
                    let Some(path) = resolve(name) else {
                        read.insert(name.clone(), ReadNeeds::unknown());
                        continue;
                    };
                    let stamp = Stamp::of(&path, grants);
                    known
                        .filter(|known| stamp.trusts(known.stamp))
                        .unwrap_or_else(|| {
                            let grants = loaded.get_or_insert_with(|| {
                                grants.map(ScriptGrants::load).unwrap_or_default()
                            });
                            ReadNeeds {
                                stamp,
                                needs: Self::read_needs(registry, grants, &path),
                            }
                        })
                }
            };
            read.insert(name.clone(), entry);
        }
        self.read = read;
        self.generation = Some(generation);
        TabNeeds {
            by_script: self
                .read
                .iter()
                .filter_map(|(name, entry)| Some((name.clone(), entry.needs?)))
                .collect(),
        }
    }

    fn read_needs(
        registry: &EngineRegistry,
        grants: &LoadedGrants,
        path: &std::path::Path,
    ) -> Option<ScriptTabNeeds> {
        let script = Script::load(path).ok()?;
        let engine = registry.resolve(path).ok()?.engine();
        ScriptCaps::of(engine, &script, grants).tab_needs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn needs(scopes: &[Scope]) -> ScriptTabNeeds {
        ScriptTabNeeds::of_scopes(scopes)
    }

    #[test]
    fn a_script_with_no_tab_scope_needs_no_tab() {
        assert_eq!(needs(&[]), ScriptTabNeeds::None);
        assert_eq!(
            needs(&[Scope::SessionsRead, Scope::UiPrompt, Scope::TabsLocal]),
            ScriptTabNeeds::None
        );
    }

    #[test]
    fn a_tab_scope_binds_the_script_to_its_tab() {
        for scope in [Scope::TabsRead, Scope::TabsWrite, Scope::TabsExec] {
            assert!(
                matches!(needs(&[scope]), ScriptTabNeeds::Bound { .. }),
                "{scope}"
            );
        }
    }

    #[test]
    fn tabs_any_frees_the_script_from_its_tab() {
        assert_eq!(
            needs(&[Scope::TabsWrite, Scope::TabsAny]),
            ScriptTabNeeds::Any
        );
    }

    #[test]
    fn typing_into_a_local_shell_needs_the_local_scope_but_reading_does_not() {
        assert_eq!(
            needs(&[Scope::TabsWrite]),
            ScriptTabNeeds::Bound { local: false }
        );
        assert_eq!(
            needs(&[Scope::TabsExec, Scope::TabsRead]),
            ScriptTabNeeds::Bound { local: false }
        );
        assert_eq!(
            needs(&[Scope::TabsWrite, Scope::TabsLocal]),
            ScriptTabNeeds::Bound { local: true }
        );
        assert_eq!(
            needs(&[Scope::TabsRead]),
            ScriptTabNeeds::Bound { local: true }
        );
    }
}
