#![cfg(unix)]

use std::ffi::OsString;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use transitus_local::{
    CLOSE_GRACE, LocalShellTransport, PtyBackend, ShellChoice, ShellExit, ShellLaunch, SystemPty,
};
use transitus_proto::transport::{ConnectTarget, Transport, TransportHalves};

const WAIT: Duration = Duration::from_secs(10);
/// Set explicitly: the default prompt differs for root (CI runs as root).
const PROMPT: &str = "ready> ";

fn sh(args: &[&str]) -> ShellLaunch {
    ShellLaunch {
        choice: ShellChoice {
            program: "/bin/sh".into(),
            args: args.iter().map(OsString::from).collect(),
            label: "sh".to_owned(),
        },
        cwd: None,
        env: vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("TERM".into(), "xterm-256color".into()),
            ("PS1".into(), PROMPT.into()),
        ],
    }
}

/// Reads until `needle` shows up or the output ends.
async fn read_until(reader: &mut (impl AsyncReadExt + Unpin), needle: &str) -> String {
    let mut seen = Vec::new();
    let mut buf = [0u8; 1024];
    while !String::from_utf8_lossy(&seen).contains(needle) {
        let n = timeout(WAIT, reader.read(&mut buf)).await.unwrap().unwrap();
        if n == 0 {
            break;
        }
        seen.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&seen).into_owned()
}

#[tokio::test]
async fn output_and_exit_code_come_through() {
    let mut process = SystemPty
        .spawn(&sh(&["-c", "printf ok; exit 3"]), 80, 24)
        .unwrap();
    let (mut reader, _writer) = process.take_halves().unwrap();

    let mut output = Vec::new();
    timeout(WAIT, reader.read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&output), "ok");
    assert_eq!(
        timeout(WAIT, process.wait()).await.unwrap(),
        ShellExit::code(3)
    );
}

#[tokio::test]
async fn resize_reaches_the_terminal() {
    let mut process = SystemPty
        .spawn(&sh(&["-c", "read line; stty size"]), 80, 24)
        .unwrap();
    let (mut reader, mut writer) = process.take_halves().unwrap();

    process.resize(100, 30).unwrap();
    writer.write_all(b"go\n").await.unwrap();

    let output = read_until(&mut reader, "30 100").await;
    assert!(output.contains("30 100"), "stty saw: {output:?}");
    assert_eq!(
        timeout(WAIT, process.wait()).await.unwrap(),
        ShellExit::code(0)
    );
}

#[tokio::test]
async fn terminate_of_an_idle_shell_reaps_it() {
    let mut process = SystemPty.spawn(&sh(&["-i"]), 80, 24).unwrap();
    let pid = process.pid();
    let (mut reader, _writer) = process.take_halves().unwrap();
    // Wait for the prompt so the shell is idle at a read.
    read_until(&mut reader, PROMPT).await;

    let exit = timeout(WAIT, process.terminate(CLOSE_GRACE))
        .await
        .unwrap()
        .expect("the shell ends");
    assert!(exit.code.is_some() || exit.signal.is_some(), "{exit:?}");
    if cfg!(target_os = "linux") {
        let proc_entry = format!("/proc/{pid}");
        assert!(
            !std::path::Path::new(&proc_entry).exists(),
            "no zombie left at {proc_entry}"
        );
    }
}

#[tokio::test]
async fn transport_close_of_an_idle_shell_reports_its_exit() {
    let mut transport = LocalShellTransport::new(sh(&["-i"])).with_size(90, 20);
    transport
        .connect(ConnectTarget::new("localhost"))
        .await
        .unwrap();
    let TransportHalves { mut reader, .. } = transport.split();
    read_until(&mut reader, PROMPT).await;

    timeout(WAIT, transport.close()).await.unwrap().unwrap();
    assert!(transport.exit_status().is_some());
}
