//! `transfer_names` target: file and directory names a hostile SFTP or SCP server lists, through
//! `transitus_ssh::transfer::paths` (compiled in as [`crate::transfer::paths`]): every
//! name from a listing reaches a local path only through these functions, so a name that gets
//! past them as anything but one plain file name is a path traversal.
//!
//! Input: the name or relative path, as bytes (read as lossy UTF-8). Invariants asserted (a
//! failure is a defect in `transitus-ssh/src/transfer/paths.rs`, never in the harness):
//!
//! - `sanitize_component` never returns an empty name, `.` or `..`, a path separator, a control
//!   or bidirectional override character, one of `<>:"|?*`, a trailing dot or space, more than
//!   255 bytes, or anything the platform reads as more than one plain component; sanitizing its
//!   own result changes nothing (so a reserved device name cannot appear after replacement);
//! - `safe_relative_path` / `join_under` build paths of at most 64 plain components, each the
//!   sanitized part, always below the root, and refuse a leading `/`;
//! - error and `display_safe` texts are free of control characters;
//! - the remote path helpers agree with each other and `check_local_target` refuses `..`.
//!
//! Seeds in `fuzz/corpus/transfer_names/` come from `seeds_protocols.rs`.

use std::path::{Component, Path};

use crate::transfer::paths::{
    MAX_COMPONENTS, MAX_NAME_BYTES, PathError, check_local_target, display_safe, join_under,
    part_path, remote_file_name, remote_join, remote_parent, remote_part_path, safe_relative_path,
    sanitize_component,
};

/// The tag of a transfer job in the name of its temporary file.
const PART_TAG: &str = "0a1b2c3d";

fn is_unsafe_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn assert_error_text(err: &PathError) {
    let text = err.to_string();
    assert!(
        !text.contains(is_unsafe_char),
        "error text carries an unsafe character: {text:?}"
    );
}

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let text: &str = &text;

    assert!(!display_safe(text).contains(is_unsafe_char));

    check_component(text);
    check_relative_path(text);
    check_remote_helpers(text);
}

fn check_component(name: &str) {
    let clean = match sanitize_component(name) {
        Ok(clean) => clean,
        Err(err) => {
            assert_error_text(&err);
            return;
        }
    };
    assert!(
        !clean.is_empty() && clean.len() <= MAX_NAME_BYTES,
        "{clean:?}"
    );
    assert!(clean != "." && clean != "..", "{name:?} became {clean:?}");
    assert!(
        !clean.contains(['/', '\\', '<', '>', ':', '"', '|', '?', '*']),
        "{clean:?}"
    );
    assert!(!clean.contains(is_unsafe_char), "{clean:?}");
    assert!(
        !clean.ends_with(['.', ' ']),
        "{name:?} became {clean:?}, which Windows would rename"
    );
    assert!(
        matches!(
            Path::new(&clean)
                .components()
                .collect::<Vec<_>>()
                .as_slice(),
            [Component::Normal(_)]
        ),
        "{name:?} became {clean:?}, which is not one plain component"
    );
    assert_eq!(
        sanitize_component(&clean).as_deref(),
        Ok(clean.as_str()),
        "sanitizing is not idempotent for {name:?}"
    );
}

fn check_relative_path(relative: &str) {
    let root = Path::new("download-root");
    match safe_relative_path(relative) {
        Ok(path) => {
            assert!(path.is_relative());
            let parts: Vec<&str> = relative.split('/').collect();
            assert!(parts.len() <= MAX_COMPONENTS);
            let components: Vec<_> = path.components().collect();
            assert_eq!(components.len(), parts.len(), "{relative:?} -> {path:?}");
            for (component, part) in components.iter().zip(&parts) {
                let Component::Normal(name) = component else {
                    panic!("{relative:?} produced the component {component:?}");
                };
                assert_eq!(
                    name.to_str(),
                    sanitize_component(part).ok().as_deref(),
                    "{relative:?} -> {path:?}"
                );
            }
            let joined = join_under(root, relative).expect("the same path joins");
            assert!(joined.starts_with(root));
            assert!(
                !joined
                    .components()
                    .any(|c| matches!(c, Component::ParentDir)),
                "{joined:?} escapes"
            );
        }
        Err(err) => {
            assert_error_text(&err);
            if relative.starts_with('/') {
                assert!(matches!(err, PathError::Absolute(_)));
            }
            assert!(join_under(root, relative).is_err());
        }
    }
}

fn check_remote_helpers(path: &str) {
    if let Some(name) = remote_file_name(path) {
        assert!(!name.is_empty() && !name.contains('/'));
        assert!(path.trim_end_matches('/').ends_with(name));
    }
    if let Some(parent) = remote_parent(path) {
        assert!(!parent.is_empty());
        assert!(path.starts_with(&parent));
    }
    // A listed name joined to a directory is that directory's child.
    if let Ok(clean) = sanitize_component(path) {
        for dir in ["", "/", "/a", "/a/", "rel"] {
            let joined = remote_join(dir, &clean);
            assert_eq!(remote_file_name(&joined), Some(clean.as_str()));
            let part = remote_part_path(&joined, PART_TAG);
            assert!(part.ends_with(".0a1b2c3d.transitus-part"));
            assert_eq!(remote_parent(&part), remote_parent(&joined));
            let name = remote_file_name(&part).expect("a part has a name");
            assert!(name.len() <= MAX_NAME_BYTES, "{name:?}");
        }
    }

    let local = Path::new(path);
    if check_local_target(local).is_ok() {
        assert!(
            !local
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        );
        assert!(local.file_name().is_some());
        assert!(
            part_path(local, PART_TAG)
                .to_string_lossy()
                .ends_with(".0a1b2c3d.transitus-part")
        );
    }
}
