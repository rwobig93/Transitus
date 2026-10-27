#![cfg(windows)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use transitus_local::{
    CLOSE_GRACE, LocalShellTransport, PtyBackend, ShellChoice, ShellExit, ShellLaunch, SystemEnv,
    SystemPty,
};
use transitus_proto::transport::{ConnectTarget, Transport, TransportHalves};

const WAIT: Duration = Duration::from_secs(20);

fn system32(program: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join(program)
}

fn launch(program: PathBuf, args: &[&str]) -> ShellLaunch {
    ShellLaunch {
        choice: ShellChoice {
            label: program.file_stem().unwrap().to_string_lossy().into_owned(),
            program,
            args: args.iter().map(OsString::from).collect(),
        },
        cwd: None,
        env: std::env::vars_os().collect(),
    }
}

fn cmd(args: &[&str]) -> ShellLaunch {
    launch(system32("cmd.exe"), args)
}

/// Reads until `needle` shows up or the output ends.
async fn read_until(reader: &mut (impl AsyncReadExt + Unpin), needle: &str) -> String {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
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
        .spawn(&cmd(&["/c", "echo ok & exit /b 3"]), 80, 24)
        .unwrap();
    let (mut reader, _writer) = process.take_halves().unwrap();

    let mut output = Vec::new();
    timeout(WAIT, reader.read_to_end(&mut output))
        .await
        .expect("the output ends once the shell exited")
        .unwrap();
    let output = String::from_utf8_lossy(&output);
    assert!(output.contains("ok"), "output: {output:?}");
    assert_eq!(
        timeout(WAIT, process.wait()).await.unwrap(),
        ShellExit::code(3)
    );
}

#[tokio::test]
async fn resize_reaches_the_console() {
    let script = "while ($true) { $null = Read-Host; \
                  Write-Output ('size=' + [Console]::WindowWidth + 'x' + [Console]::WindowHeight + ';') }";
    let powershell = launch(
        system32(r"WindowsPowerShell\v1.0\powershell.exe"),
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
    );
    let mut process = SystemPty.spawn(&powershell, 80, 24).unwrap();
    let (mut reader, mut writer) = process.take_halves().unwrap();

    process.resize(100, 30).unwrap();
    let mut seen = String::new();
    // The resize travels apart from the input, so ask until the new size shows.
    for _ in 0..20 {
        writer.write_all(b"\r").await.unwrap();
        seen = read_until(&mut reader, ";").await;
        if seen.contains("size=100x30;") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen.contains("size=100x30;"), "powershell saw: {seen:?}");
    assert!(process.terminate(CLOSE_GRACE).await.is_some());
}

#[tokio::test]
async fn terminate_of_an_idle_cmd_returns() {
    let mut process = SystemPty.spawn(&cmd(&[]), 80, 24).unwrap();
    let (mut reader, _writer) = process.take_halves().unwrap();
    read_until(&mut reader, ">").await;

    let exit = timeout(Duration::from_secs(5), process.terminate(CLOSE_GRACE))
        .await
        .expect("no deadlock on close")
        .expect("the shell ends");
    assert!(exit.code.is_some(), "{exit:?}");
}

#[tokio::test]
async fn terminate_during_an_unread_output_flood_returns() {
    let mut process = SystemPty
        .spawn(
            &cmd(&["/c", "for /L %i in (1,1,200000) do @echo flood line %i"]),
            80,
            24,
        )
        .unwrap();
    let (mut reader, _writer) = process.take_halves().unwrap();
    // Let the output fill every buffer between the console and the reader.
    read_until(&mut reader, "flood line").await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let exit = timeout(Duration::from_secs(10), process.terminate(CLOSE_GRACE))
        .await
        .expect("no deadlock while output is pending");
    assert!(exit.is_some());
    drop(reader);
}

#[tokio::test]
async fn transport_runs_the_detected_shell() {
    let mut transport = LocalShellTransport::new(ShellLaunch::detect(&SystemEnv)).with_size(90, 25);
    transport
        .connect(ConnectTarget::new("localhost"))
        .await
        .unwrap();
    let TransportHalves { mut reader, .. } = transport.split();
    let output = read_until(&mut reader, ">").await;
    assert!(output.contains('>'), "prompt: {output:?}");

    timeout(Duration::from_secs(10), transport.close())
        .await
        .unwrap()
        .unwrap();
    assert!(transport.exit_status().is_some());
}
