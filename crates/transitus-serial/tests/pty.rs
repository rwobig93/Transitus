//! The real `tokio-serial` backend against a pseudo-terminal pair, which
//! stands in for a virtual serial cable (the same thing `socat` creates).
//! Unix only: Windows has no PTYs, and testing there needs a virtual COM
//! pair driver (com0com), so these tests are skipped by `cfg`.
#![cfg(unix)]

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_serial::{SerialPort as _, SerialStream};
use transitus_core::model::{DataBits, FlowControl, Parity, StopBits};
use transitus_proto::lifecycle::ConnectionLifecycle;
use transitus_proto::transport::{
    ConnectTarget, ErrorKind, Transport, TransportEvent, TransportState,
};
use transitus_serial::{SerialConfig, SerialError, SerialTransport, reconnect_policy};

const WAIT: Duration = Duration::from_secs(5);

/// Creates a PTY pair and returns the master end plus the slave's device
/// path. The slave end opened by `pair()` is closed so the path can be
/// opened afresh through the transport; the pty lives as long as the master.
fn virtual_cable() -> (SerialStream, String) {
    let (master, slave) = SerialStream::pair().expect("pty pair");
    let path = slave.name().expect("slave has a device path");
    drop(slave);
    (master, path)
}

async fn connect(path: &str, config: SerialConfig) -> SerialTransport {
    let mut transport = SerialTransport::new(config);
    transport
        .connect(ConnectTarget::new(path))
        .await
        .unwrap_or_else(|err| panic!("open {path}: {err}"));
    transport
}

#[tokio::test]
async fn round_trips_bytes_with_explicit_line_settings() {
    let (mut master, path) = virtual_cable();
    let config = SerialConfig {
        baud_rate: 115_200,
        data_bits: DataBits::Eight,
        parity: Parity::None,
        stop_bits: StopBits::One,
        flow_control: FlowControl::None,
    };
    let mut transport = connect(&path, config).await;
    let halves = transport.split();
    let (mut reader, mut writer) = (halves.reader, halves.writer);
    let payload: Vec<u8> = (0u8..=255).collect();

    writer.write_all(&payload).await.unwrap();
    let mut received = vec![0u8; payload.len()];
    timeout(WAIT, master.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, payload);

    master.write_all(&payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    timeout(WAIT, reader.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn opens_with_non_default_line_settings() {
    let (mut master, path) = virtual_cable();
    let config = SerialConfig {
        baud_rate: 19_200,
        data_bits: DataBits::Eight,
        parity: Parity::Even,
        stop_bits: StopBits::Two,
        flow_control: FlowControl::Hardware,
    };
    let mut transport = connect(&path, config).await;
    let halves = transport.split();
    let (mut reader, mut writer) = (halves.reader, halves.writer);

    writer.write_all(b"show version\r").await.unwrap();
    let mut received = [0u8; 13];
    timeout(WAIT, master.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"show version\r");

    master.write_all(b"router#").await.unwrap();
    let mut prompt = [0u8; 7];
    timeout(WAIT, reader.read_exact(&mut prompt))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&prompt, b"router#");
}

#[tokio::test]
async fn break_calls_reach_the_port() {
    let (_master, path) = virtual_cable();
    let transport = connect(&path, SerialConfig::default()).await;
    let control = transport.control();

    control
        .send_break(Duration::from_millis(20))
        .await
        .expect("break");
    control.set_break(true).expect("assert break");
    control.set_break(false).expect("clear break");
}

/// A PTY has no modem-control lines (`TIOCMBIS`/`TIOCMBIC` fail with ENOTTY),
/// so DTR/RTS need a real UART or a null-modem pair. Run manually with
/// `TRANSITUS_SERIAL_TEST_PORT=/dev/ttyUSB0 cargo test -p transitus-serial
/// --test pty -- --ignored`.
#[tokio::test]
#[ignore = "needs a real serial port with modem-control lines: set TRANSITUS_SERIAL_TEST_PORT"]
async fn dtr_and_rts_calls_reach_a_real_port() {
    let path = std::env::var("TRANSITUS_SERIAL_TEST_PORT")
        .expect("set TRANSITUS_SERIAL_TEST_PORT to a real serial port");
    let transport = connect(&path, SerialConfig::default()).await;
    let control = transport.control();

    control.set_dtr(true).expect("dtr on");
    control.set_dtr(false).expect("dtr off");
    control.set_rts(true).expect("rts on");
    control.set_rts(false).expect("rts off");
}

#[tokio::test]
async fn opening_a_missing_path_reports_not_found() {
    let mut transport = SerialTransport::new(SerialConfig::default());

    let err = transport
        .connect(ConnectTarget::new("/dev/transitus-no-such-port"))
        .await
        .unwrap_err();

    assert!(err.to_string().contains("not found"), "{err}");
    assert_eq!(
        transport.state(),
        TransportState::Failed(ErrorKind::Connect)
    );
    assert!(matches!(
        transport.control().set_dtr(true),
        Err(SerialError::NotConnected)
    ));
}

#[tokio::test]
async fn closing_the_far_end_is_seen_as_an_unplug_and_triggers_reconnecting() {
    let (master, path) = virtual_cable();
    let lifecycle = ConnectionLifecycle::spawn(
        SerialTransport::new(SerialConfig::default()),
        ConnectTarget::new(&path),
        reconnect_policy(Duration::from_millis(20)),
        None,
    );
    timeout(WAIT, async {
        while lifecycle.state() != TransportState::Connected {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("connect over the virtual cable");
    let mut events = lifecycle.subscribe_events();

    drop(master); // the "unplug"

    let mut seen = Vec::new();
    timeout(WAIT, async {
        while !seen.contains(&TransportEvent::StateChanged(TransportState::Reconnecting)) {
            seen.push(events.recv().await.unwrap());
        }
    })
    .await
    .expect("Reconnecting after the far end closed");
    assert!(seen.contains(&TransportEvent::Disconnected), "{seen:?}");
}
