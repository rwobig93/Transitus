//! Exercises `pkcs11.rs` against a real SoftHSM2 (BSD-2-Clause) module: slot
//! discovery, a hermetic throwaway token, and a login/session-close cycle.
//!
//! This is the only test in the crate that requires an actual PKCS#11
//! module on disk, so it is the one that can be legitimately absent from a
//! given machine (no SoftHSM2 installed) without that being a real failure -
//! `ci/linux/Dockerfile` installs SoftHSM2 and sets `TRANSITUS_REQUIRE_
//! SOFTHSM=1` so CI turns "not found" into a hard failure instead of a
//! silent skip; a plain dev machine without SoftHSM2 (for example this
//! crate's own Windows development host) gets a loud `eprintln!` skip
//! instead.
//!
//! Token setup goes through `Pkcs11Module::init_token`/`init_user_pin`
//! (`C_InitToken`/`C_InitPIN` via `cryptoki`) rather than shelling out to
//! `softhsm2-util`: SoftHSM2's documented design always keeps one blank,
//! uninitialized-token slot available for `C_InitToken`
//! (<https://opendnssec.readthedocs.io/en/latest/softhsm2-design/>), so no
//! external process is needed to provision a fresh token. `cargo xtask
//! test` runs the workspace test suite through `cargo-nextest`, which -
//! unlike plain `cargo test`'s default same-process test runner - always
//! runs each test in its own process, so setting `SOFTHSM2_CONF` as a
//! process-global env var here is safe.
//!
//! This is its own integration-test binary (not a unit test inside the
//! library crate) so the `unsafe` `std::env::set_var` requires (edition
//! 2024, since mutating the environment races other threads reading it)
//! stays out of `transitus-smartcard` itself - its own lints
//! (`unsafe_code = "deny"`, inherited from the workspace) need no
//! suppression, matching `transitus-core/tests/zeroize_probe.rs`'s pattern.
#![allow(unsafe_code)]

use std::path::Path;

use cryptoki::types::AuthPin;

use transitus_smartcard::pin::{MockPinPrompt, PinRequest};
use transitus_smartcard::pkcs11::{Pkcs11Module, discover_module_path};

const SO_PIN: &str = "12345678";
const USER_PIN: &str = "123456";
const TOKEN_LABEL: &str = "transitus-test-token";

fn looks_like_softhsm(path: &Path) -> bool {
    path.to_string_lossy()
        .to_ascii_lowercase()
        .contains("softhsm")
}

#[tokio::test]
async fn softhsm2_slot_discovery_and_session_lifecycle() {
    let required = std::env::var("TRANSITUS_REQUIRE_SOFTHSM").is_ok();

    let module_path = match discover_module_path(None) {
        Some(path) if looks_like_softhsm(&path) => path,
        _ if required => panic!(
            "TRANSITUS_REQUIRE_SOFTHSM=1 but auto-discovery found no SoftHSM2 PKCS#11 module; \
             CI must not silently skip this test - check ci/linux/Dockerfile installed \
             libsofthsm2 at one of pkcs11.rs's candidate paths"
        ),
        _ => {
            eprintln!(
                "skipping softhsm2_slot_discovery_and_session_lifecycle: no SoftHSM2 PKCS#11 \
                 module found by auto-discovery on this host (set TRANSITUS_REQUIRE_SOFTHSM=1 \
                 to make this a hard failure instead)"
            );
            return;
        }
    };

    let temp = tempfile::tempdir().expect("create temp dir");
    let token_dir = temp.path().join("tokens");
    std::fs::create_dir_all(&token_dir).expect("create token dir");
    let conf_path = temp.path().join("softhsm2.conf");
    std::fs::write(
        &conf_path,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            token_dir.display()
        ),
    )
    .expect("write softhsm2.conf");
    // SoftHSM2 reads SOFTHSM2_CONF at C_Initialize time - set it before
    // loading the module so this run gets its own hermetic token store
    // rather than any system-wide one.
    // SAFETY: nextest runs each test in its own process (see this file's
    // module docs), so no other thread in this process reads/writes the
    // environment concurrently with this call.
    unsafe {
        std::env::set_var("SOFTHSM2_CONF", &conf_path);
    }

    let module = Pkcs11Module::load(&module_path).expect("load SoftHSM2 module");

    let blank_slots = module
        .slots_with_token()
        .expect("list slots with a token present");
    let slot = *blank_slots
        .first()
        .expect("SoftHSM2 always exposes one blank slot ready for C_InitToken");

    let so_pin = AuthPin::new(SO_PIN.into());
    module
        .init_token(slot, &so_pin, TOKEN_LABEL)
        .expect("initialize the throwaway token");

    let user_pin = AuthPin::new(USER_PIN.into());
    module
        .init_user_pin(slot, &so_pin, &user_pin)
        .expect("set the throwaway token's user PIN");

    // SoftHSM2 may reassign the initialized token to a different slot than
    // the blank one it started in, so find it by label rather than reusing
    // `slot`.
    let initialized = module
        .slots_with_initialized_token()
        .expect("list slots with an initialized token");
    let token_slot = initialized
        .into_iter()
        .find(|slot| {
            module
                .token_info(*slot)
                .map(|info| info.label() == TOKEN_LABEL)
                .unwrap_or(false)
        })
        .expect("find the token just initialized");

    let prompt = MockPinPrompt::returning_pin(USER_PIN);
    let session = module
        .open_session(token_slot, &prompt, PinRequest::new(TOKEN_LABEL))
        .await
        .expect("open a session and log in with the token's user PIN");
    session.close();
}
