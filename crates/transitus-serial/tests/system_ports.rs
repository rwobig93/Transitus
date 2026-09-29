//! The real backend against the machine it runs on. Enumeration must succeed
//! whether the machine has zero, one or many serial ports; the assertions
//! therefore hold for any of them.

use transitus_serial::{SerialTransport, SystemBackend};

#[test]
fn enumeration_succeeds_with_any_number_of_ports() {
    let ports = SerialTransport::list_ports().expect("enumeration must not fail");

    for port in &ports {
        assert!(!port.path.is_empty(), "every port has a device path");
    }
    let mut paths: Vec<_> = ports.iter().map(|p| p.path.clone()).collect();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), ports.len(), "no port is listed twice");
}

#[test]
fn system_backend_lists_the_same_ports_as_the_transport_helper() {
    let via_backend = SystemBackend::list_ports().unwrap();
    let via_transport = SerialTransport::list_ports().unwrap();
    assert_eq!(via_backend.len(), via_transport.len());
}
