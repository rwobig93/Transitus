//! Secrets the user typed for a script run (`ui.secret`, a `secret` form field or script
//! parameter), held by the API process in memory for that run only. A script gets an opaque
//! [`SecretHandle`] instead of the text, and the only thing it can do with one is name it as
//! the `secret_input` of `tabs.run_command`, which types the value into the command itself.
//!
//! The script secrets a run reads or writes (`secrets.get`, `secrets.set`) reach the script as
//! text, but the store watches them too ([`RunSecrets::watch`]), so the run's reports and output
//! hide them as they hide typed secrets.
//!
//! # Lifetime
//!
//! [`RunSecrets::forget_run`] drops a run's values, which wipes them, when the run ends:
//! [`super::ScriptHost::run`] for every run it starts (through [`super::ApiBackend::end_run`]),
//! the revoke or expiry of a Python run's scoped token, and the close of an owner connection
//! of the local API that made calls as the run (a CLI run forwarded to the GUI). Cancel,
//! timeout and a crashed script end one of these, so they forget too.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::Value;

use crate::api::ui::MASKED;
use crate::api::{ApiError, ErrorKind, MAX_SECRET_BYTES, RunKey, SecretHandle, SecretValue};

/// What one run holds: typed secrets behind handles, and the script secret values it read or
/// wrote, which have no handle.
#[derive(Default)]
struct Held {
    handles: HashMap<SecretHandle, SecretValue>,
    watched: Vec<SecretValue>,
}

/// The typed secrets of every live run, by run, and the script secret values each run read or
/// wrote.
#[derive(Default)]
pub struct RunSecrets {
    runs: Mutex<HashMap<RunKey, Held>>,
}

impl RunSecrets {
    /// The most secrets one run holds at once.
    pub const MAX_PER_RUN: usize = 16;
    /// The most distinct script secret values one run may read or write.
    pub const MAX_WATCHED_PER_RUN: usize = 1024;

    pub fn new() -> Self {
        Self::default()
    }

    /// Keeps `values` for `run` and returns a new handle for each, in order. All are kept or
    /// none: a value longer than [`MAX_SECRET_BYTES`] bytes, or more than
    /// [`RunSecrets::MAX_PER_RUN`] in the run, fails the whole call.
    pub fn keep(
        &self,
        run: &RunKey,
        values: Vec<SecretValue>,
    ) -> Result<Vec<SecretHandle>, ApiError> {
        if values
            .iter()
            .any(|value| value.expose_secret().len() > MAX_SECRET_BYTES)
        {
            return Err(ApiError::invalid(format!(
                "a secret is longer than {MAX_SECRET_BYTES} bytes"
            )));
        }
        let mut runs = self.runs();
        let held = &mut runs.entry(run.clone()).or_default().handles;
        if held.len() + values.len() > Self::MAX_PER_RUN {
            return Err(ApiError::invalid(format!(
                "a run holds at most {} secrets",
                Self::MAX_PER_RUN
            )));
        }
        let mut handles = Vec::with_capacity(values.len());
        for value in values {
            let handle = loop {
                let handle = Self::new_handle()?;
                if !held.contains_key(&handle) {
                    break handle;
                }
            };
            held.insert(handle.clone(), value);
            handles.push(handle);
        }
        Ok(handles)
    }

    /// The value behind `handle` for `run`, the run that created it. A malformed handle, one
    /// of another run, one forgotten and a caller without a run all fail with the same
    /// `InvalidRequest`, which never repeats the handle.
    pub fn resolve(&self, run: Option<&RunKey>, handle: &str) -> Result<SecretValue, ApiError> {
        let (Some(run), Ok(handle)) = (run, SecretHandle::parse(handle)) else {
            return Err(unknown());
        };
        self.runs()
            .get(run)
            .and_then(|held| held.handles.get(&handle))
            .cloned()
            .ok_or_else(unknown)
    }

    /// Adds `value`, a script secret `run` read or wrote, to what [`RunSecrets::mask`] hides for
    /// the run until it is forgotten. It gets no handle and does not count against
    /// [`RunSecrets::MAX_PER_RUN`]; a value already watched is not added twice. Fails once the
    /// run watches [`RunSecrets::MAX_WATCHED_PER_RUN`] values, so the caller must not hand the
    /// value on.
    pub fn watch(&self, run: &RunKey, value: &SecretValue) -> Result<(), ApiError> {
        let mut runs = self.runs();
        let watched = &mut runs.entry(run.clone()).or_default().watched;
        if watched.contains(value) {
            return Ok(());
        }
        if watched.len() >= Self::MAX_WATCHED_PER_RUN {
            return Err(ApiError::new(
                ErrorKind::ResourceLimit,
                format!(
                    "a run may read or write at most {} different script secret values",
                    Self::MAX_WATCHED_PER_RUN
                ),
            ));
        }
        watched.push(value.clone());
        Ok(())
    }

    /// Drops every value of `run`; its handles stop resolving at once.
    pub fn forget_run(&self, run: &RunKey) {
        let forgotten = self.runs().remove(run);
        // Wiped here, outside the lock.
        drop(forgotten);
    }

    /// How many typed secrets `run` holds behind handles.
    pub fn held(&self, run: &RunKey) -> usize {
        self.runs().get(run).map_or(0, |held| held.handles.len())
    }

    /// `text` with every exact occurrence of a secret typed for `run`, or of a script secret
    /// value it read or wrote, replaced by [`MASKED`]; a longer secret goes first, so one that
    /// holds another is hidden whole.
    pub fn mask(&self, run: &RunKey, text: &str) -> String {
        let runs = self.runs();
        let mut values: Vec<&str> = runs
            .get(run)
            .into_iter()
            .flat_map(|held| held.handles.values().chain(&held.watched))
            .map(SecretValue::expose_secret)
            .filter(|value| !value.is_empty())
            .collect();
        values.sort_by_key(|value| std::cmp::Reverse(value.len()));
        values.into_iter().fold(text.to_owned(), |masked, value| {
            masked.replace(value, MASKED)
        })
    }

    /// `value` with [`RunSecrets::mask`] applied to every string in it, object keys aside.
    pub fn mask_json(&self, run: &RunKey, value: Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.mask(run, &text)),
            Value::Array(items) => Value::Array(
                items
                    .into_iter()
                    .map(|item| self.mask_json(run, item))
                    .collect(),
            ),
            Value::Object(fields) => Value::Object(
                fields
                    .into_iter()
                    .map(|(key, item)| (key, self.mask_json(run, item)))
                    .collect(),
            ),
            other => other,
        }
    }

    fn new_handle() -> Result<SecretHandle, ApiError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| {
            ApiError::new(
                ErrorKind::Unavailable,
                "the system's random source failed, so no secret handle could be made",
            )
        })?;
        Ok(SecretHandle::from_bytes(bytes))
    }

    fn runs(&self) -> MutexGuard<'_, HashMap<RunKey, Held>> {
        self.runs.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn unknown() -> ApiError {
    ApiError::invalid("unknown secret handle")
}

/// Where in a call's params an engine meets a secret handle object, followed key by key from the
/// method: only `secret_input.handle` of `tabs.run_command` and `passphrase` of `export.write`
/// and `import.apply` take one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandleParam {
    Elsewhere,
    RunCommand,
    SecretInput,
    /// The params of a call on an export file.
    ExportFile,
    Handle,
}

impl HandleParam {
    /// What an engine says when a handle object is anywhere else.
    pub const MISPLACED: &'static str = "a secret handle can only be the `secret_input.handle` of tabs.run_command or the `passphrase` of export.write and import.apply";

    pub fn root(method: &str) -> Self {
        match method {
            "tabs.run_command" => Self::RunCommand,
            "export.write" | "import.apply" => Self::ExportFile,
            _ => Self::Elsewhere,
        }
    }

    /// The place of the value under `key` of an object at this place.
    pub fn child(self, key: &str) -> Self {
        match (self, key) {
            (Self::RunCommand, "secret_input") => Self::SecretInput,
            (Self::SecretInput, "handle") => Self::Handle,
            (Self::ExportFile, "passphrase") => Self::Handle,
            _ => Self::Elsewhere,
        }
    }

    /// The place of an array item.
    pub fn item(self) -> Self {
        Self::Elsewhere
    }

    pub fn takes_handle(self) -> bool {
        self == Self::Handle
    }
}

/// Where a call's result holds secret handles, read from the call's own params: `handle` of
/// `ui.secret`, and the `values` of a `ui.form`'s `secret` fields. Engines turn those into
/// handle objects; every other string stays a string.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HandleSlots(Vec<Vec<String>>);

impl HandleSlots {
    pub fn of(method: &str, params: &Value) -> Self {
        match method {
            "ui.secret" => Self(vec![vec!["handle".to_owned()]]),
            "ui.form" => Self(
                params["fields"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|field| field["type"] == "secret")
                    .filter_map(|field| field["name"].as_str())
                    .map(|name| vec!["values".to_owned(), name.to_owned()])
                    .collect(),
            ),
            _ => Self::default(),
        }
    }

    /// Takes the handles out of `result`, leaving `null` in their place, with the path of
    /// each (object keys from the root). Only well-formed handles are taken.
    pub fn take(&self, result: &mut Value) -> Vec<(Vec<String>, SecretHandle)> {
        let mut taken = Vec::new();
        for path in &self.0 {
            let Some(slot) = path
                .iter()
                .try_fold(&mut *result, |value, key| value.get_mut(key.as_str()))
            else {
                continue;
            };
            if let Some(handle) = slot.as_str().and_then(|id| SecretHandle::parse(id).ok()) {
                *slot = Value::Null;
                taken.push((path.clone(), handle));
            }
        }
        taken
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use transitus_core::logging::Secret;
    use zeroize::Zeroize;

    use super::*;

    fn typed(text: &str) -> SecretValue {
        SecretValue::new(Secret::new(text.to_owned()))
    }

    #[test]
    fn a_handle_resolves_only_for_the_run_that_made_it() {
        let store = RunSecrets::new();
        let (mine, other) = (RunKey::generate(), RunKey::generate());

        let handle = store.keep(&mine, vec![typed("hunter2")]).expect("kept")[0].clone();

        let id = handle.expose_id();
        assert_eq!(
            store.resolve(Some(&mine), id).expect("own").expose_secret(),
            "hunter2"
        );
        let failures = [
            store.resolve(Some(&other), id),
            store.resolve(None, id),
            store.resolve(Some(&mine), "sec_00000000000000000000000000000000"),
            store.resolve(Some(&mine), "not-a-handle"),
        ];
        for failure in failures {
            let err = failure.expect_err("refused");
            assert_eq!(err.kind, ErrorKind::InvalidRequest);
            assert_eq!(err.message, "unknown secret handle");
        }
    }

    #[test]
    fn handles_are_random_and_never_repeat() {
        let store = RunSecrets::new();
        let run = RunKey::generate();

        let handles = store
            .keep(&run, vec![typed("a"), typed("a")])
            .expect("kept");

        assert_ne!(handles[0], handles[1]);
        assert_eq!(store.held(&run), 2);
    }

    #[test]
    fn mask_hides_the_exact_values_typed_for_that_run_only() {
        let store = RunSecrets::new();
        let (mine, other) = (RunKey::generate(), RunKey::generate());
        store
            .keep(
                &mine,
                vec![typed("hunter2"), typed("hunter2-long"), typed("")],
            )
            .expect("kept");
        store.keep(&other, vec![typed("elsewhere")]).expect("kept");

        let masked = store.mask(&mine, "a hunter2 b hunter2-long c elsewhere hunter2");

        assert_eq!(masked, "a <secret> b <secret> c elsewhere <secret>");
        assert_eq!(store.mask(&mine, "nothing to hide"), "nothing to hide");
        assert_eq!(
            store.mask(&RunKey::generate(), "hunter2"),
            "hunter2",
            "a run without secrets masks nothing"
        );
    }

    #[test]
    fn a_watched_value_is_masked_for_its_run_only_without_a_handle_until_forgotten() {
        let store = RunSecrets::new();
        let (mine, other) = (RunKey::generate(), RunKey::generate());
        let value = typed("nbt_token");
        let dropped = value.watch();

        store.watch(&mine, &value).expect("watched");
        store.watch(&mine, &typed("nbt_token")).expect("again");
        drop(value);

        assert_eq!(store.mask(&mine, "auth nbt_token"), "auth <secret>");
        assert_eq!(store.mask(&other, "auth nbt_token"), "auth nbt_token");
        assert_eq!(store.held(&mine), 0, "a watched value is no handle");
        store.forget_run(&mine);
        assert!(dropped.upgrade().is_none(), "forgotten, so wiped");
        assert_eq!(store.mask(&mine, "auth nbt_token"), "auth nbt_token");
    }

    #[test]
    fn watching_does_not_count_against_typed_secrets_and_is_bounded() {
        let store = RunSecrets::new();
        let run = RunKey::generate();
        for n in 0..RunSecrets::MAX_WATCHED_PER_RUN {
            store.watch(&run, &typed(&format!("v{n}"))).expect("room");
        }

        let full = store.watch(&run, &typed("one more"));

        assert_eq!(full.expect_err("full").kind, ErrorKind::ResourceLimit);
        assert!(store.watch(&run, &typed("v0")).is_ok(), "already watched");
        assert_eq!(store.mask(&run, "one more"), "one more");
        let typed_ones = (0..RunSecrets::MAX_PER_RUN).map(|n| typed(&format!("t{n}")));
        assert!(store.keep(&run, typed_ones.collect()).is_ok());
    }

    #[test]
    fn a_run_holds_at_most_16_and_a_refused_batch_keeps_nothing() {
        let store = RunSecrets::new();
        let run = RunKey::generate();

        store
            .keep(&run, (0..15).map(|n| typed(&n.to_string())).collect())
            .expect("15");
        let two = store.keep(&run, vec![typed("x"), typed("y")]);
        let sixteenth = store.keep(&run, vec![typed("z")]);
        let seventeenth = store.keep(&run, vec![typed("w")]);

        assert_eq!(two.expect_err("over").kind, ErrorKind::InvalidRequest);
        assert!(sixteenth.is_ok());
        assert!(seventeenth.expect_err("17").message.contains("16"));
        assert_eq!(store.held(&run), 16);
        assert!(
            store
                .keep(&RunKey::generate(), vec![typed("other run")])
                .is_ok()
        );
    }

    #[test]
    fn a_secret_is_at_most_1024_bytes() {
        let store = RunSecrets::new();
        let run = RunKey::generate();

        assert!(store.keep(&run, vec![typed(&"x".repeat(1024))]).is_ok());
        let err = store
            .keep(&run, vec![typed(&"x".repeat(1025))])
            .expect_err("too long");
        assert!(!err.message.contains("xxxx"), "{}", err.message);
    }

    #[test]
    fn forgetting_a_run_drops_its_values_and_its_handles() {
        let store = RunSecrets::new();
        let (run, other) = (RunKey::generate(), RunKey::generate());
        let value = typed("hunter2");
        let watch = value.watch();
        let handle = store.keep(&run, vec![value]).expect("kept")[0].clone();
        let kept = store.keep(&other, vec![typed("kept")]).expect("other")[0].clone();

        store.forget_run(&run);

        assert!(watch.upgrade().is_none(), "the value was dropped, so wiped");
        assert!(store.resolve(Some(&run), handle.expose_id()).is_err());
        assert_eq!(store.held(&run), 0);
        assert!(store.resolve(Some(&other), kept.expose_id()).is_ok());
        store.forget_run(&run);
    }

    /// Records whether it was wiped.
    struct Probe(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl Zeroize for Probe {
        fn zeroize(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn the_core_secret_wipes_its_value_when_dropped() {
        let wiped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        drop(Secret::new(Probe(wiped.clone())));

        assert!(wiped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn only_run_command_secret_input_handle_takes_a_handle_object() {
        let path = |method: &str, keys: &[&str]| {
            keys.iter()
                .fold(HandleParam::root(method), |at, key| at.child(key))
        };

        assert!(path("tabs.run_command", &["secret_input", "handle"]).takes_handle());
        assert!(!path("tabs.run_command", &["handle"]).takes_handle());
        assert!(!path("tabs.run_command", &["secret_input", "prompt"]).takes_handle());
        assert!(!path("tabs.send_text", &["secret_input", "handle"]).takes_handle());
        for file_call in ["export.write", "import.apply"] {
            assert!(
                path(file_call, &["passphrase"]).takes_handle(),
                "{file_call}"
            );
            assert!(!path(file_call, &["path"]).takes_handle(), "{file_call}");
        }
        assert!(
            !path("tabs.run_command", &["secret_input"])
                .item()
                .child("handle")
                .takes_handle()
        );
    }

    const ID: &str = "sec_00112233445566778899aabbccddeeff";

    #[test]
    fn handle_slots_come_from_the_calls_own_params() {
        let mut secret = json!({ "submitted": true, "handle": ID });
        let mut form = json!({ "submitted": true, "values": { "pw": ID, "user": ID, "n": 3 } });
        let fields = json!({ "fields": [
            { "name": "user", "type": "string" },
            { "name": "pw", "type": "secret" },
            { "name": "gone", "type": "secret" },
        ] });

        let from_secret = HandleSlots::of("ui.secret", &json!({})).take(&mut secret);
        let from_form = HandleSlots::of("ui.form", &fields).take(&mut form);

        assert_eq!(from_secret.len(), 1);
        assert_eq!(from_secret[0].0, ["handle"]);
        assert_eq!(secret["handle"], Value::Null);
        assert_eq!(from_form.len(), 1);
        assert_eq!(from_form[0].0, ["values", "pw"]);
        assert_eq!(from_form[0].1.expose_id(), ID);
        assert_eq!(form["values"]["user"], ID, "a string field stays a string");
        assert!(
            HandleSlots::of("tabs.list", &json!({}))
                .take(&mut json!({ "handle": ID }))
                .is_empty()
        );
        let mut dismissed = json!({ "submitted": false });
        assert!(
            HandleSlots::of("ui.secret", &json!({}))
                .take(&mut dismissed)
                .is_empty()
        );
    }
}
