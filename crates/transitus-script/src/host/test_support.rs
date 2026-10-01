//! A fake live host and a store in a temp folder, shared by the host and engine tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{ButtonBarId, CredentialRef, SessionId};
use transitus_core::settings::LockedFields;

use super::{EngineRegistry, Limits, LogSink, MemoryLog, RunRequest, ScriptHost};
use crate::api::{
    Api, ApiError, CancelToken, ErrorKind, Host, HostFuture, ScreenText, ScriptError, TabId,
    TabInfo, WaitMatch, WaitPattern,
};

/// The password [`FakeHost`] returns for its one vault entry.
pub const SECRET: &str = "hunter2-s3cret";

/// Records sends; `wait_for` never matches; the vault has one entry.
pub struct FakeHost {
    pub sent: Mutex<Vec<(TabId, Vec<u8>)>>,
    pub credential: CredentialRef,
}

impl Host for FakeHost {
    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn connect(&self, _session: SessionId) -> HostFuture<'_, TabInfo> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "no GUI")) })
    }

    fn disconnect(&self, _tab: TabId) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn send(&self, tab: TabId, bytes: Vec<u8>) -> HostFuture<'_, ()> {
        self.sent.lock().expect("lock").push((tab, bytes));
        Box::pin(async { Ok(()) })
    }

    fn read_screen(&self, _tab: TabId) -> HostFuture<'_, ScreenText> {
        Box::pin(async { Err(ApiError::not_found("no tab")) })
    }

    fn read_scrollback(&self, _tab: TabId, _lines: u32) -> HostFuture<'_, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn wait_for(&self, _tab: TabId, _pattern: WaitPattern) -> HostFuture<'_, WaitMatch> {
        Box::pin(std::future::pending())
    }

    fn broadcast(&self, _target: SendTarget<TabId>, _bytes: Vec<u8>) -> HostFuture<'_, Vec<TabId>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn invoke_button(&self, _tab: TabId, _bar: ButtonBarId, _index: u32) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
        let id = self.credential;
        Box::pin(async move { Ok(vec![id]) })
    }

    fn resolve_password(&self, _id: CredentialRef) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Ok(Secret::new(SECRET.to_owned())) })
    }
}

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub host: Arc<FakeHost>,
    pub api: Arc<Api>,
}

impl Fixture {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let host = Arc::new(FakeHost {
            sent: Mutex::new(Vec::new()),
            credential: CredentialRef::random(),
        });
        let api = Api::open(dir.path(), LockedFields::default(), host.clone()).expect("api");
        Self {
            dir,
            host,
            api: Arc::new(api),
        }
    }

    pub fn request(&self, path: &Path, log: Arc<dyn LogSink>) -> RunRequest {
        RunRequest {
            path: path.to_owned(),
            args: BTreeMap::new(),
            cancel: CancelToken::new(),
            log,
        }
    }

    /// Runs `source` as `script.lua` with the built-in engines.
    pub fn run_lua(
        &self,
        source: &str,
        limits: Limits,
        cancel: CancelToken,
    ) -> (Result<(), ScriptError>, Arc<MemoryLog>) {
        let path = write_script(self.dir.path(), "script.lua", source);
        let log = Arc::new(MemoryLog::default());
        let host = ScriptHost::new(self.api.clone(), EngineRegistry::builtin()).with_limits(limits);
        let mut request = self.request(&path, log.clone());
        request.cancel = cancel;
        request.args.insert("target".into(), "core-sw1".into());
        (host.run(request), log)
    }

    /// What was sent to tabs so far, one string per send.
    pub fn sent_text(&self) -> Vec<String> {
        self.host
            .sent
            .lock()
            .expect("lock")
            .iter()
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .collect()
    }
}

pub fn write_script(dir: &Path, name: &str, source: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, source).expect("write script");
    path
}
