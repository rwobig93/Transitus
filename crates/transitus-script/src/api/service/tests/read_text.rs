use super::*;
use crate::api::TabAccess;

fn read(
    f: &Fixture,
    origin: &CallOrigin,
    params: Value,
) -> impl Future<Output = Result<Value, ApiError>> {
    let request = Request::from_json("tabs.read_text", params);
    let api = &f.api;
    async move { api.call_as(request?, origin, &CancelToken::new()).await }
}

#[tokio::test]
async fn a_read_reaches_the_host_with_its_checked_limits_and_returns_the_page() {
    let f = fixture();

    let page = read(
        &f,
        &CallOrigin::anonymous(),
        json!({ "tab": 3, "from_line": 7, "max_lines": 50, "include_screen": true }),
    )
    .await
    .expect("page");

    assert_eq!(
        page,
        json!({ "lines": ["line"], "first_line": 7, "next_line": 8, "oldest_line": 5,
                "lost_lines": 0, "truncated": false })
    );
    let reads = f.host.text_reads.lock().expect("lock");
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].0, TabId(3));
    assert!(reads[0].1.include_screen());
}

#[tokio::test]
async fn limits_outside_their_range_never_reach_the_host() {
    let f = fixture();

    for params in [
        json!({ "tab": 1, "max_lines": 0 }),
        json!({ "tab": 1, "max_lines": 10_001 }),
        json!({ "tab": 1, "max_bytes": 0 }),
        json!({ "tab": 1, "max_bytes": 4_194_305 }),
    ] {
        let err = read(&f, &CallOrigin::anonymous(), params.clone())
            .await
            .expect_err("out of range");
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{params}");
    }
    assert!(f.host.text_reads.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn a_run_bound_to_another_tab_cannot_read_the_text() {
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            open: vec![TabId(1), TabId(2)],
            ..FakeHost::default()
        },
    );
    let bound = CallOrigin::new("deploy.lua", true).with_tab_access(TabAccess::Bound(TabId(1)));

    read(&f, &bound, json!({ "tab": 1 }))
        .await
        .expect("its tab");
    let err = read(&f, &bound, json!({ "tab": 2 }))
        .await
        .expect_err("another tab");

    assert_eq!(err.kind, ErrorKind::TabOutOfScope);
    assert_eq!(f.host.text_reads.lock().expect("lock").len(), 1);
}

#[tokio::test]
async fn a_host_without_text_reading_is_unavailable() {
    struct NoText;
    impl Host for NoText {
        fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn connect(&self, _: SessionId) -> HostFuture<'_, TabInfo> {
            unreachable!()
        }
        fn disconnect(&self, _: TabId) -> HostFuture<'_, ()> {
            unreachable!()
        }
        fn send(&self, _: TabId, _: Vec<u8>) -> HostFuture<'_, SendResult> {
            unreachable!()
        }
        fn read_screen(&self, _: TabId) -> HostFuture<'_, ScreenText> {
            unreachable!()
        }
        fn read_scrollback(&self, _: TabId, _: u32) -> HostFuture<'_, Vec<String>> {
            unreachable!()
        }
        fn wait_for(&self, _: TabId, _: WaitPattern) -> HostFuture<'_, WaitMatch> {
            unreachable!()
        }
        fn broadcast(
            &self,
            _: SendTarget<TabId>,
            _: Vec<u8>,
            _: BroadcastCaller,
        ) -> HostFuture<'_, Vec<TabId>> {
            unreachable!()
        }
        fn invoke_button(&self, _: TabId, _: ButtonBarId, _: u32) -> HostFuture<'_, ()> {
            unreachable!()
        }
        fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
            unreachable!()
        }
        fn vault_usernames(
            &self,
            _: Vec<CredentialRef>,
        ) -> HostFuture<'_, HashMap<CredentialRef, String>> {
            unreachable!()
        }
        fn resolve_password(
            &self,
            _origin: CallOrigin,
            _: CredentialRef,
        ) -> HostFuture<'_, Secret<String>> {
            unreachable!()
        }
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let api = Api::open(dir.path(), LockedFields::default(), Arc::new(NoText)).expect("open");

    let err = api
        .call(
            Request::from_json("tabs.read_text", json!({ "tab": 1 })).expect("request"),
            &CancelToken::new(),
        )
        .await
        .expect_err("no text reading");

    assert_eq!(err.kind, ErrorKind::Unavailable);
}
