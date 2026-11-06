//! Proves `MockTransport` is usable from outside `transitus-proto` through
//! its public API only - this file only sees what an external crate (the SSH client
//! SSH, Telnet, Serial) would see.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transitus_proto::mock::{MockTransport, MockTransportConfig};
use transitus_proto::transport::{ConnectTarget, Transport, TransportHalves};

#[tokio::test]
async fn mock_transport_is_usable_from_outside_the_crate() {
    let mut transport = MockTransport::new(MockTransportConfig::default());
    transport
        .connect(ConnectTarget::new("mock://loopback"))
        .await
        .expect("connect");

    let mut peer = transport
        .take_peer()
        .expect("peer half available after connect");
    let TransportHalves {
        mut reader,
        mut writer,
    } = transport.split();

    writer
        .write_all(b"hello")
        .await
        .expect("write from client half");
    let mut received = [0u8; 5];
    peer.read_exact(&mut received)
        .await
        .expect("read on peer half");
    assert_eq!(&received, b"hello");

    peer.write_all(b"world")
        .await
        .expect("write from peer half");
    let mut echoed = [0u8; 5];
    reader
        .read_exact(&mut echoed)
        .await
        .expect("read on client half");
    assert_eq!(&echoed, b"world");

    assert_eq!(transport.write_log(), vec![b"hello".to_vec()]);
    assert_eq!(transport.connect_call_count(), 1);
}
