//! What the integration tests of the CLI share.

use std::path::Path;

use transitus_script::host::{
    ConsentSubject, Dispatch, EngineRegistry, Script, ScriptConsents, ScriptIdentities,
};

/// Records the consent the user's `script approve` would, for the Lua or JavaScript script at
/// `script` in a lab whose data directory is `data` (settings in `data/config`, library in
/// `data/scripts`), so a test of what a script does need not answer the question first. A
/// script that cannot be loaded, or is no Lua or JavaScript script, is left alone.
pub fn approve(data: &Path, builtin: Option<&Path>, script: &Path) {
    let Ok(loaded) = Script::load(script) else {
        return;
    };
    let registry = EngineRegistry::builtin();
    let Ok(Dispatch::InProcess(engine)) = registry.resolve(script) else {
        return;
    };
    let mut identities = ScriptIdentities::new(data.join("scripts"));
    if let Some(root) = builtin {
        identities = identities.with_builtin_root(root);
    }
    ConsentSubject::of(&loaded, engine.comment_prefix(), None, Some(&identities))
        .expect("subject")
        .approve(&ScriptConsents::in_config_dir(&data.join("config")))
        .expect("approved");
}
