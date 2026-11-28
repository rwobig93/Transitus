use super::*;

#[tokio::test]
async fn a_request_outside_the_group_is_refused_instead_of_panicking() {
    let f = fixture();
    let origin = CallOrigin::new("misrouted.lua", false);
    let cancel = CancelToken::new();
    let request = || Request::from_json("folders.list", json!({})).expect("request");
    let other = || Request::from_json("sessions.list", json!({})).expect("request");

    let results = [
        f.api.dispatch_folder(other(), &origin, &cancel).await,
        f.api.dispatch_profile(request(), &origin, &cancel).await,
        f.api.dispatch_session(request(), &origin, &cancel).await,
        f.api.dispatch_tab(request(), &origin, &cancel).await,
        f.api.dispatch_ui(request(), &origin, &cancel).await,
        f.api.dispatch_vault(request(), &origin, &cancel).await,
    ];

    for result in results {
        let err = result.expect_err("refused");
        assert_eq!(err.kind, ErrorKind::InvalidRequest);
    }
}
