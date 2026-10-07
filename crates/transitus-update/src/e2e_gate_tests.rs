//! The 15-9 compile-time gate: the e2e hook constructors exist only with the `e2e-test-hooks`
//! feature. Runs in every test build, with and without the feature.
//!
//! An inherent associated function takes precedence over a trait's function of the same name,
//! so `ReleaseSource::from_e2e_env()` resolves to the stand-in below exactly when the type has no
//! hook of its own. Which one was called shows in the type of the result.

use std::any::{Any, TypeId};

use crate::{ReleaseSource, TrustedKeys};

/// What the stand-in returns.
struct HookAbsent;

#[cfg_attr(
    feature = "e2e-test-hooks",
    allow(
        dead_code,
        reason = "with the feature the real hooks shadow the stand-in"
    )
)]
trait StandIn {
    fn from_e2e_env() -> HookAbsent {
        HookAbsent
    }
}

impl StandIn for ReleaseSource {}
impl StandIn for TrustedKeys {}

fn is_stand_in<T: Any>(_: &T) -> bool {
    TypeId::of::<T>() == TypeId::of::<HookAbsent>()
}

#[test]
fn the_hook_constructors_exist_only_with_the_feature() {
    let hooks_build = cfg!(feature = "e2e-test-hooks");

    assert_eq!(is_stand_in(&ReleaseSource::from_e2e_env()), !hooks_build);
    assert_eq!(is_stand_in(&TrustedKeys::from_e2e_env()), !hooks_build);
}

#[test]
fn without_the_feature_the_build_uses_the_official_source_and_the_release_keys() {
    if cfg!(feature = "e2e-test-hooks") {
        return;
    }
    assert_eq!(
        ReleaseSource::for_build().latest_release_url(),
        ReleaseSource::official().latest_release_url()
    );
    assert_eq!(
        format!("{:?}", TrustedKeys::for_build()),
        format!("{:?}", TrustedKeys::embedded())
    );
}
