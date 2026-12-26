//! Entry points of the `script_rpc` and `script_manifest` fuzz targets: the parsers of what a
//! local API client sends and of the comment blocks a script file opens with. A failed assertion
//! or panic is a defect in the parser, never in this harness.

use serde_json::Value;

use crate::host::{Manifest, Parameters};
use crate::python::PythonManifest;
use crate::rpc::protocol::{Frame, parse, read_frame};

/// The bytes of a connection to the local API, read as the server does: one frame after the
/// other until the connection closes or a frame is too large.
///
/// Input: one byte for the frame limit (1 to 4096 bytes, a power of two) and the bytes the client
/// sent. A line never exceeds the limit, and a call that cannot be answered names an id the
/// response may carry: null, a string or a number.
pub fn rpc_line(data: &[u8]) {
    let Some((&limit, mut connection)) = data.split_first() else {
        return;
    };
    let limit = 1_usize << (limit % 13);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap_or_else(|err| panic!("no runtime: {err}"));
    runtime.block_on(async {
        while let Ok(Frame::Line(line)) = read_frame(&mut connection, limit).await {
            assert!(line.len() <= limit, "{} of {limit} bytes", line.len());
            assert!(!line.contains(&b'\n'));
            let id = match parse(&line) {
                Ok(call) => call.id.unwrap_or(Value::Null),
                Err((id, _)) => id,
            };
            assert!(
                matches!(id, Value::Null | Value::String(_) | Value::Number(_)),
                "{id}"
            );
        }
    });
}

/// The manifest and the parameter declarations of a script.
///
/// Input: one byte for the language (modulo 3: Lua, JavaScript, Python) and the source, which is
/// skipped when it is not UTF-8, as no script file is.
pub fn manifest(data: &[u8]) {
    let Some((&language, source)) = data.split_first() else {
        return;
    };
    let Ok(source) = std::str::from_utf8(source) else {
        return;
    };
    let comment = ["--", "//", "#"][usize::from(language % 3)];
    let _ = Manifest::parse_if_present(source, comment);
    let _ = Parameters::parse(source, comment);
    if comment == "#" {
        let _ = PythonManifest::parse_if_present(source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_connections_and_manifests_do_not_panic() {
        for limit in 0..=u8::MAX {
            for sent in [
                &b""[..],
                b"\n",
                b"{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"m\"}\n[]\nlast",
                &[0xff; 64],
            ] {
                rpc_line(&[&[limit], sent].concat());
            }
        }
        for source in [
            "transitus:capabilities\napi = [\"tabs:read\"]",
            "transitus:capabilities\nvault = [1]\ntransitus:capabilities",
            "transitus:parameters\n[[parameter]]\nname = \"a\"\ntype = \"integer\"\nmin = nan",
        ] {
            for (language, comment) in ["--", "//", "#"].into_iter().enumerate() {
                let script: String = source
                    .lines()
                    .map(|line| format!("{comment} {line}\n"))
                    .collect();
                manifest(&[&[language as u8], script.as_bytes()].concat());
            }
        }
        manifest(&[0, 0xff]);
    }
}
