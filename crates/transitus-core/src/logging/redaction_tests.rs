use serde::Serialize;

use super::Secret;

const SENTINEL: &str = "sentinel-hunter2-do-not-leak";

#[derive(Debug, Serialize)]
struct HoldsSecret {
    label: String,
    secret: Secret<String>,
}

fn sample() -> HoldsSecret {
    HoldsSecret {
        label: "account".to_string(),
        secret: Secret::new(SENTINEL.to_string()),
    }
}

#[test]
fn debug_output_never_contains_the_secret() {
    let holder = sample();
    let output = format!("{holder:?}");
    assert!(
        !output.contains(SENTINEL),
        "Debug output leaked the secret: {output}"
    );
}

#[test]
fn display_output_never_contains_the_secret() {
    let secret = Secret::new(SENTINEL.to_string());
    let output = format!("{secret}");
    assert!(
        !output.contains(SENTINEL),
        "Display output leaked the secret: {output}"
    );
}

#[test]
fn serde_json_output_never_contains_the_secret() {
    let holder = sample();
    let output = serde_json::to_string(&holder).expect("serialization should not fail");
    assert!(
        !output.contains(SENTINEL),
        "serde_json output leaked the secret: {output}"
    );
}

#[test]
fn expose_secret_returns_the_original_string_unchanged() {
    let secret = Secret::new(SENTINEL.to_string());
    assert_eq!(secret.expose_secret(), SENTINEL);
}

#[test]
fn expose_secret_returns_the_original_bytes_unchanged() {
    let bytes = vec![0xDEu8, 0xAD, 0xBE, 0xEF, 0x00, 0xFFu8];
    let secret = Secret::new(bytes.clone());
    assert_eq!(secret.expose_secret(), &bytes);
}
