//! Port access: enumeration, line configuration, control lines and error
//! classification.
//!
//! Everything that touches the operating system goes through the small
//! [`PortBackend`] / [`SerialLink`] trait pair, so enumeration, configuration
//! and reconnect-on-unplug logic can be unit tested against a fake without
//! any hardware. [`SystemBackend`] is the real implementation on top of
//! `tokio-serial` (which wraps `serialport`, MPL-2.0 - see the crate docs).

use std::cmp::Ordering;
use std::io;
use std::path::Path;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_serial::SerialPort as _;
use transitus_core::model::{DataBits, FlowControl, Parity, SerialSessionConfig, StopBits};

/// Line parameters of a serial connection, mapped one-to-one onto
/// `tokio_serial::SerialPortBuilder` options.
///
/// The enums are the ones the session model in `transitus-core` already
/// persists, so a saved session converts losslessly via
/// [`From<&SerialSessionConfig>`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SerialConfig {
    pub baud_rate: u32,
    pub data_bits: DataBits,
    pub parity: Parity,
    pub stop_bits: StopBits,
    pub flow_control: FlowControl,
}

impl Default for SerialConfig {
    /// 9600 baud, 8 data bits, no parity, 1 stop bit, no flow control (9600
    /// 8N1) - the lowest common denominator of network gear console ports.
    fn default() -> Self {
        Self {
            baud_rate: 9600,
            data_bits: DataBits::Eight,
            parity: Parity::None,
            stop_bits: StopBits::One,
            flow_control: FlowControl::None,
        }
    }
}

impl From<&SerialSessionConfig> for SerialConfig {
    /// The port path of the session is not part of the line parameters; it is
    /// passed as the `ConnectTarget` at connect time.
    fn from(session: &SerialSessionConfig) -> Self {
        let line = session.line();
        Self {
            baud_rate: line.baud_rate,
            data_bits: line.data_bits,
            parity: line.parity,
            stop_bits: line.stop_bits,
            flow_control: line.flow_control,
        }
    }
}

impl SerialConfig {
    pub(crate) fn native_data_bits(&self) -> tokio_serial::DataBits {
        match self.data_bits {
            DataBits::Five => tokio_serial::DataBits::Five,
            DataBits::Six => tokio_serial::DataBits::Six,
            DataBits::Seven => tokio_serial::DataBits::Seven,
            DataBits::Eight => tokio_serial::DataBits::Eight,
        }
    }

    pub(crate) fn native_parity(&self) -> tokio_serial::Parity {
        match self.parity {
            Parity::None => tokio_serial::Parity::None,
            Parity::Odd => tokio_serial::Parity::Odd,
            Parity::Even => tokio_serial::Parity::Even,
        }
    }

    pub(crate) fn native_stop_bits(&self) -> tokio_serial::StopBits {
        match self.stop_bits {
            StopBits::One => tokio_serial::StopBits::One,
            StopBits::Two => tokio_serial::StopBits::Two,
        }
    }

    pub(crate) fn native_flow_control(&self) -> tokio_serial::FlowControl {
        match self.flow_control {
            FlowControl::None => tokio_serial::FlowControl::None,
            FlowControl::Software => tokio_serial::FlowControl::Software,
            FlowControl::Hardware => tokio_serial::FlowControl::Hardware,
        }
    }

    pub(crate) fn builder(&self, path: &str) -> tokio_serial::SerialPortBuilder {
        tokio_serial::new(path, self.baud_rate)
            .data_bits(self.native_data_bits())
            .parity(self.native_parity())
            .stop_bits(self.native_stop_bits())
            .flow_control(self.native_flow_control())
    }
}

/// USB identity of a serial port, where the OS provides it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbInfo {
    pub vendor_id: u16,
    pub product_id: u16,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial_number: Option<String>,
}

/// How a serial port is attached to the machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortKind {
    Usb(UsbInfo),
    Pci,
    Bluetooth,
    Unknown,
}

/// An enumerated serial port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerialPortInfo {
    /// Device path to pass as the `ConnectTarget`: `/dev/ttyUSB0`, `COM3`.
    pub path: String,
    pub kind: PortKind,
}

impl SerialPortInfo {
    fn from_native(native: &tokio_serial::SerialPortInfo) -> Self {
        let kind = match &native.port_type {
            tokio_serial::SerialPortType::UsbPort(usb) => PortKind::Usb(UsbInfo {
                vendor_id: usb.vid,
                product_id: usb.pid,
                manufacturer: usb.manufacturer.clone(),
                product: usb.product.clone(),
                serial_number: usb.serial_number.clone(),
            }),
            tokio_serial::SerialPortType::PciPort => PortKind::Pci,
            tokio_serial::SerialPortType::BluetoothPort => PortKind::Bluetooth,
            tokio_serial::SerialPortType::Unknown => PortKind::Unknown,
        };
        Self {
            path: native.port_name.clone(),
            kind,
        }
    }

    /// Converts and orders a raw enumeration result: converted one-to-one,
    /// sorted by path with embedded numbers compared numerically so `COM3`
    /// sorts before `COM10`. Zero, one or many ports are all valid.
    pub(crate) fn from_native_list(native: &[tokio_serial::SerialPortInfo]) -> Vec<Self> {
        let mut ports: Vec<Self> = native.iter().map(Self::from_native).collect();
        ports.sort_by(|a, b| natural_cmp(&a.path, &b.path));
        ports
    }
}

/// Compares strings treating runs of ASCII digits as numbers.
fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.chars().peekable(), b.chars().peekable());
    loop {
        match (a.peek().copied(), b.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let take_number = |it: &mut std::iter::Peekable<std::str::Chars<'_>>| {
                    let mut digits = String::new();
                    while let Some(c) = it.next_if(char::is_ascii_digit) {
                        digits.push(c);
                    }
                    digits.trim_start_matches('0').to_owned()
                };
                let (na, nb) = (take_number(&mut a), take_number(&mut b));
                let ordering = na.len().cmp(&nb.len()).then_with(|| na.cmp(&nb));
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            (Some(x), Some(y)) => {
                if x != y {
                    return x.cmp(&y);
                }
                a.next();
                b.next();
            }
        }
    }
}

/// An open serial port: async byte I/O plus the modem-control operations.
///
/// The control methods are synchronous (they are single ioctls / driver
/// calls) and are only ever invoked from explicit user actions, never
/// automatically.
pub trait SerialLink: AsyncRead + AsyncWrite + Send + Unpin + 'static {
    /// Asserts (`true`) or clears (`false`) the break condition.
    fn set_break(&mut self, asserted: bool) -> io::Result<()>;
    /// Sets the DTR (data terminal ready) line.
    fn set_dtr(&mut self, level: bool) -> io::Result<()>;
    /// Sets the RTS (request to send) line.
    fn set_rts(&mut self, level: bool) -> io::Result<()>;
}

/// Access to serial ports: enumeration and opening. The seam that lets the
/// transport be tested without hardware.
pub trait PortBackend: Send + Sync + 'static {
    type Link: SerialLink;

    /// Lists the serial ports currently present. Never fails merely because
    /// there are none.
    fn list(&self) -> io::Result<Vec<SerialPortInfo>>;

    /// Opens `path` with `config`. Called from within a tokio runtime (the
    /// real implementation registers the descriptor with the reactor).
    fn open(&self, path: &str, config: &SerialConfig) -> io::Result<Self::Link>;
}

/// The real backend, over `tokio-serial`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemBackend;

impl SystemBackend {
    /// Lists the serial ports of this machine.
    pub fn list_ports() -> io::Result<Vec<SerialPortInfo>> {
        Self.list()
    }
}

impl PortBackend for SystemBackend {
    type Link = tokio_serial::SerialStream;

    fn list(&self) -> io::Result<Vec<SerialPortInfo>> {
        // Without libudev (not enabled: no libudev1 runtime dependency)
        // serialport scans `/sys/class/tty` on Linux and panics if it does
        // not exist (a stripped-down container), so treat that as "no ports".
        if cfg!(target_os = "linux") && !Path::new("/sys/class/tty").is_dir() {
            return Ok(Vec::new());
        }
        let native = tokio_serial::available_ports()?;
        Ok(SerialPortInfo::from_native_list(&native))
    }

    fn open(&self, path: &str, config: &SerialConfig) -> io::Result<Self::Link> {
        Ok(tokio_serial::SerialStream::open(&config.builder(path))?)
    }
}

impl SerialLink for tokio_serial::SerialStream {
    fn set_break(&mut self, asserted: bool) -> io::Result<()> {
        let result = if asserted {
            tokio_serial::SerialPort::set_break(&*self)
        } else {
            tokio_serial::SerialPort::clear_break(&*self)
        };
        Ok(result?)
    }

    fn set_dtr(&mut self, level: bool) -> io::Result<()> {
        Ok(self.write_data_terminal_ready(level)?)
    }

    fn set_rts(&mut self, level: bool) -> io::Result<()> {
        Ok(self.write_request_to_send(level)?)
    }
}

/// Errors surfaced by this crate's own operations.
#[derive(Debug, thiserror::Error)]
pub enum SerialError {
    #[error("serial port {path} not found - the device may be unplugged")]
    NotFound { path: String },
    #[error("{}", permission_denied_guidance(path))]
    PermissionDenied { path: String },
    #[error("failed to open serial port {path}: {source}")]
    Open { path: String, source: io::Error },
    #[error("serial port is not connected")]
    NotConnected,
    #[error("serial control operation failed: {0}")]
    Control(#[source] io::Error),
}

impl SerialError {
    /// Classifies an open failure for `path`.
    pub fn from_open(path: &str, source: io::Error) -> Self {
        match source.kind() {
            io::ErrorKind::NotFound => Self::NotFound { path: path.into() },
            io::ErrorKind::PermissionDenied => Self::PermissionDenied { path: path.into() },
            _ => Self::Open {
                path: path.into(),
                source,
            },
        }
    }
}

/// The actionable message for a permission-denied open on this platform.
pub fn permission_denied_guidance(path: &str) -> String {
    guidance_for(path, cfg!(target_os = "linux"))
}

pub(crate) fn guidance_for(path: &str, linux: bool) -> String {
    if linux {
        format!(
            "permission denied opening {path} - add your user to the `dialout` group \
             (`sudo usermod -aG dialout $USER`; the group is `uucp` on Arch-based \
             distributions), then log out and back in"
        )
    } else {
        format!(
            "access denied opening {path} - the port may already be in use by another \
             application, or your account may lack permission to use it"
        )
    }
}

/// Whether `err` means the device behind an open port has gone away
/// (unplugged, powered off, driver removed), as opposed to a transient or
/// unrelated I/O error.
pub fn is_unplug_error(err: &io::Error) -> bool {
    use io::ErrorKind::{
        BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected, NotFound, UnexpectedEof,
    };
    if matches!(
        err.kind(),
        NotFound | BrokenPipe | UnexpectedEof | NotConnected | ConnectionAborted | ConnectionReset
    ) {
        return true;
    }
    err.raw_os_error().is_some_and(is_unplug_os_code)
}

/// EIO, ENXIO, ENODEV and EPIPE: what a tty read/write returns once a USB
/// serial adapter is yanked (the numbers agree on Linux and macOS).
#[cfg(unix)]
fn is_unplug_os_code(code: i32) -> bool {
    matches!(code, 5 | 6 | 19 | 32)
}

/// ERROR_ACCESS_DENIED (what a removed COM port reports), ERROR_NOT_READY,
/// ERROR_GEN_FAILURE, ERROR_DEV_NOT_EXIST, ERROR_OPERATION_ABORTED,
/// ERROR_DEVICE_NOT_CONNECTED.
#[cfg(windows)]
fn is_unplug_os_code(code: i32) -> bool {
    matches!(code, 5 | 21 | 31 | 55 | 995 | 1167)
}

#[cfg(not(any(unix, windows)))]
fn is_unplug_os_code(_code: i32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn native(name: &str, port_type: tokio_serial::SerialPortType) -> tokio_serial::SerialPortInfo {
        tokio_serial::SerialPortInfo {
            port_name: name.into(),
            port_type,
        }
    }

    #[test]
    fn enumeration_of_zero_ports_is_empty_not_an_error() {
        assert!(SerialPortInfo::from_native_list(&[]).is_empty());
    }

    #[test]
    fn enumeration_exposes_path_and_usb_identity() {
        let usb = tokio_serial::SerialPortType::UsbPort(tokio_serial::UsbPortInfo {
            vid: 0x0403,
            pid: 0x6001,
            serial_number: Some("A1".into()),
            manufacturer: Some("FTDI".into()),
            product: Some("FT232R".into()),
        });
        let ports = SerialPortInfo::from_native_list(&[native("/dev/ttyUSB0", usb)]);
        assert_eq!(
            ports,
            vec![SerialPortInfo {
                path: "/dev/ttyUSB0".into(),
                kind: PortKind::Usb(UsbInfo {
                    vendor_id: 0x0403,
                    product_id: 0x6001,
                    manufacturer: Some("FTDI".into()),
                    product: Some("FT232R".into()),
                    serial_number: Some("A1".into()),
                }),
            }]
        );
    }

    #[test]
    fn enumeration_maps_every_port_type_and_sorts_naturally() {
        let ports = SerialPortInfo::from_native_list(&[
            native("COM10", tokio_serial::SerialPortType::PciPort),
            native("COM3", tokio_serial::SerialPortType::BluetoothPort),
            native("COM2", tokio_serial::SerialPortType::Unknown),
        ]);
        let summary: Vec<_> = ports.iter().map(|p| (p.path.as_str(), &p.kind)).collect();
        assert_eq!(
            summary,
            vec![
                ("COM2", &PortKind::Unknown),
                ("COM3", &PortKind::Bluetooth),
                ("COM10", &PortKind::Pci),
            ]
        );
    }

    #[test]
    fn natural_sort_handles_leading_zeros_and_prefixes() {
        assert_eq!(natural_cmp("ttyS2", "ttyS10"), Ordering::Less);
        assert_eq!(natural_cmp("ttyS10", "ttyS2"), Ordering::Greater);
        assert_eq!(natural_cmp("ttyS02", "ttyS2"), Ordering::Equal);
        assert_eq!(natural_cmp("ttyACM0", "ttyUSB0"), Ordering::Less);
        assert_eq!(natural_cmp("COM1", "COM1"), Ordering::Equal);
        assert_eq!(natural_cmp("COM", "COM1"), Ordering::Less);
    }

    #[test]
    fn config_maps_every_line_parameter() {
        let all = [
            (DataBits::Five, tokio_serial::DataBits::Five),
            (DataBits::Six, tokio_serial::DataBits::Six),
            (DataBits::Seven, tokio_serial::DataBits::Seven),
            (DataBits::Eight, tokio_serial::DataBits::Eight),
        ];
        for (ours, theirs) in all {
            let config = SerialConfig {
                data_bits: ours,
                ..Default::default()
            };
            assert_eq!(config.native_data_bits(), theirs);
        }
        let parities = [
            (Parity::None, tokio_serial::Parity::None),
            (Parity::Odd, tokio_serial::Parity::Odd),
            (Parity::Even, tokio_serial::Parity::Even),
        ];
        for (ours, theirs) in parities {
            let config = SerialConfig {
                parity: ours,
                ..Default::default()
            };
            assert_eq!(config.native_parity(), theirs);
        }
        let stops = [
            (StopBits::One, tokio_serial::StopBits::One),
            (StopBits::Two, tokio_serial::StopBits::Two),
        ];
        for (ours, theirs) in stops {
            let config = SerialConfig {
                stop_bits: ours,
                ..Default::default()
            };
            assert_eq!(config.native_stop_bits(), theirs);
        }
        let flows = [
            (FlowControl::None, tokio_serial::FlowControl::None),
            (FlowControl::Software, tokio_serial::FlowControl::Software),
            (FlowControl::Hardware, tokio_serial::FlowControl::Hardware),
        ];
        for (ours, theirs) in flows {
            let config = SerialConfig {
                flow_control: ours,
                ..Default::default()
            };
            assert_eq!(config.native_flow_control(), theirs);
        }
    }

    #[test]
    fn config_converts_from_session_config() {
        let session = SerialSessionConfig {
            port: "COM7".into(),
            baud_rate: Some(115_200),
            data_bits: Some(DataBits::Seven),
            parity: Some(Parity::Even),
            stop_bits: Some(StopBits::Two),
            flow_control: Some(FlowControl::Hardware),
            credential: None,
        };
        assert_eq!(
            SerialConfig::from(&session),
            SerialConfig {
                baud_rate: 115_200,
                data_bits: DataBits::Seven,
                parity: Parity::Even,
                stop_bits: StopBits::Two,
                flow_control: FlowControl::Hardware,
            }
        );
    }

    #[test]
    fn open_errors_are_classified() {
        let not_found = SerialError::from_open("COM9", io::ErrorKind::NotFound.into());
        assert!(matches!(not_found, SerialError::NotFound { .. }));
        let denied = SerialError::from_open("COM9", io::ErrorKind::PermissionDenied.into());
        assert!(matches!(denied, SerialError::PermissionDenied { .. }));
        let other = SerialError::from_open("COM9", io::ErrorKind::InvalidInput.into());
        assert!(matches!(other, SerialError::Open { .. }));
    }

    #[test]
    fn linux_permission_guidance_names_the_dialout_group() {
        let message = guidance_for("/dev/ttyUSB0", true);
        assert!(message.contains("/dev/ttyUSB0"));
        assert!(message.contains("dialout"));
        assert!(message.contains("usermod -aG dialout"));
    }

    #[test]
    fn non_linux_permission_guidance_does_not_mention_dialout() {
        let message = guidance_for("COM3", false);
        assert!(message.contains("COM3"));
        assert!(!message.contains("dialout"));
    }

    #[test]
    fn unplug_errors_are_recognised() {
        for kind in [
            io::ErrorKind::NotFound,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::NotConnected,
        ] {
            assert!(is_unplug_error(&io::Error::from(kind)), "{kind:?}");
        }
        assert!(!is_unplug_error(&io::Error::from(
            io::ErrorKind::InvalidInput
        )));
        assert!(!is_unplug_error(&io::Error::from(
            io::ErrorKind::Interrupted
        )));
    }

    #[cfg(unix)]
    #[test]
    fn unix_unplug_errnos_are_recognised() {
        for code in [5, 6, 19, 32] {
            assert!(
                is_unplug_error(&io::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
        // EACCES and EINVAL are not an unplug.
        assert!(!is_unplug_error(&io::Error::from_raw_os_error(13)));
        assert!(!is_unplug_error(&io::Error::from_raw_os_error(22)));
    }

    #[cfg(windows)]
    #[test]
    fn windows_unplug_codes_are_recognised() {
        for code in [5, 21, 31, 55, 995, 1167] {
            assert!(
                is_unplug_error(&io::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
        assert!(!is_unplug_error(&io::Error::from_raw_os_error(87)));
    }
}
