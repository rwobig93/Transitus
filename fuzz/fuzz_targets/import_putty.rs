#![no_main]

use libfuzzer_sys::fuzz_target;
use transitus_import::{
    ForwardKind, MAX_HOST_KEYS, PortForward, PuttyHostKey, PuttyImport, PuttyImporter, SessionName,
};

// Input: 1 mode byte (modulo 5) + the bytes for that entry point: a `.reg` export, one session
// file, a `PortForwardings` value, an `sshhostkeys` file or an encoded session name.
fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    match mode % 5 {
        0 => check_import(PuttyImporter::reg_export().read(body)),
        1 => check_import(PuttyImporter::session_file("fuzz session").read(body)),
        2 => {
            let Ok(text) = std::str::from_utf8(body) else {
                return;
            };
            for forward in PortForward::parse_list(text).unwrap_or_default() {
                assert_ne!(forward.source_port, 0);
                match forward.kind {
                    ForwardKind::Dynamic => assert!(forward.destination.is_none()),
                    ForwardKind::Local | ForwardKind::Remote => {
                        assert!(forward.destination.is_some_and(|(_, port)| port != 0));
                    }
                }
            }
        }
        3 => {
            for key in PuttyHostKey::parse_file(body, MAX_HOST_KEYS).unwrap_or_default() {
                check_host_key(&key);
            }
        }
        _ => {
            let Ok(text) = std::str::from_utf8(body) else {
                return;
            };
            if let Ok(name) = SessionName::decode(text) {
                assert!(!name.is_empty());
                assert!(!name.chars().any(|c| c.is_control() && c != '\t'));
            }
        }
    }
});

fn check_import(result: transitus_import::Result<PuttyImport>) {
    let Ok(import) = result else {
        return;
    };
    import
        .bundle
        .validate()
        .expect("an imported bundle validates");
    assert!(import.host_keys.len() <= MAX_HOST_KEYS);
    import.host_keys.iter().for_each(check_host_key);
}

// A known_hosts line must stay one line, whatever the host key text held.
fn check_host_key(key: &PuttyHostKey) {
    if let Ok(line) = key.known_hosts_line() {
        assert!(!line.contains(['\n', '\r']), "known_hosts line is one line");
    }
}
