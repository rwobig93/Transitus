//! Reaching security keys on every transport: [`SecurityKeys`] lists and opens them (the real
//! ones are [`SystemKeys`]; tests plug in virtual keys), a [`KeyRef`] names one listed key, a
//! [`Channel`] is an opened one, and [`KeyOpener`] finds the key to use.
//!
//! The order is USB first (several keys are narrowed to the one the user touches), then the
//! first NFC key on a reader that opens, then the first paired BLE key that connects. A transport
//! that cannot be listed (no pcscd, no bluetoothd) lists no keys.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::FidoError;
use crate::ble::platform::{self as ble_platform, BleLink};
use crate::ble::{BleChannel, BleDeviceInfo, BleIo};
use crate::ctap::{CtapChannel, Limits};
use crate::ctaphid::{CtapHid, CtapReply, Exchange, HidIo};
use crate::hid::{self, HidDeviceInfo, HidTransport};
use crate::nfc::reader::{self as nfc_reader, NfcDeviceInfo, PcscCard};
use crate::nfc::{CardIo, NfcChannel};
use crate::pin::{ClientPin, PinToken, TokenRequest};
use crate::select::{Selecting, Selection, select_by_touch};

/// The security keys a caller reaches.
pub trait SecurityKeys: Send + Sync + 'static {
    type Io: HidIo + Send + 'static;
    type Card: CardIo + Send + 'static;
    type Ble: BleIo + Send + 'static;

    /// The USB FIDO keys connected now.
    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError>;
    /// Opens the USB key at `path`.
    fn open(&self, path: &str) -> Result<Self::Io, FidoError>;
    /// Exchanges `pin` for a PIN token of the USB key at `path`; the key must not be open
    /// elsewhere in this process meanwhile.
    fn pin_token(&self, path: &str, pin: &str) -> Result<PinToken, FidoError>;
    /// The NFC keys lying on a reader now.
    fn list_nfc(&self) -> Result<Vec<NfcDeviceInfo>, FidoError>;
    /// Connects to the card on `reader`.
    fn open_nfc(&self, reader: &str) -> Result<Self::Card, FidoError>;
    /// The paired BLE keys known now.
    fn list_ble(&self) -> Result<Vec<BleDeviceInfo>, FidoError>;
    /// Opens the BLE key at `path`, connecting it first when it is not connected.
    fn open_ble(&self, path: &str, limits: Limits<'_>) -> Result<Self::Ble, FidoError>;
    /// Exchanges `pin` for the token `request` names, over an open channel to the key.
    fn channel_token(
        &self,
        channel: &mut dyn CtapChannel,
        pin: &str,
        request: TokenRequest<'_>,
        limits: Limits<'_>,
    ) -> Result<PinToken, FidoError> {
        ClientPin::token(channel, pin, request, limits)
    }
}

/// USB keys through hidapi, NFC keys through PC/SC and BLE keys through BlueZ.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemKeys;

impl SecurityKeys for SystemKeys {
    type Io = HidTransport;
    type Card = PcscCard;
    type Ble = BleLink;

    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError> {
        hid::list_devices()
    }

    fn open(&self, path: &str) -> Result<HidTransport, FidoError> {
        HidTransport::open(path)
    }

    fn pin_token(&self, path: &str, pin: &str) -> Result<PinToken, FidoError> {
        PinToken::obtain(path, pin)
    }

    fn list_nfc(&self) -> Result<Vec<NfcDeviceInfo>, FidoError> {
        nfc_reader::list_keys()
    }

    fn open_nfc(&self, reader: &str) -> Result<PcscCard, FidoError> {
        PcscCard::open(reader)
    }

    fn list_ble(&self) -> Result<Vec<BleDeviceInfo>, FidoError> {
        ble_platform::list_keys()
    }

    fn open_ble(&self, path: &str, limits: Limits<'_>) -> Result<BleLink, FidoError> {
        BleLink::open(path, limits)
    }
}

/// One key, by the transport it is reached over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyRef {
    Hid(HidDeviceInfo),
    Nfc(NfcDeviceInfo),
    Ble(BleDeviceInfo),
}

impl KeyRef {
    /// The product the key names (a BLE key the name it has in the Bluetooth settings); NFC keys
    /// name none.
    pub fn product(&self) -> &str {
        match self {
            Self::Hid(device) => &device.product,
            Self::Nfc(_) => "",
            Self::Ble(device) => &device.name,
        }
    }
}

/// An open channel to one key.
pub enum Channel<K: SecurityKeys> {
    Hid(CtapHid<K::Io>),
    Nfc(NfcChannel<K::Card>),
    Ble(BleChannel<K::Ble>),
}

impl<K: SecurityKeys> CtapChannel for Channel<K> {
    fn ctap2(
        &mut self,
        command: u8,
        cbor: &[u8],
        exchange: Exchange<'_>,
    ) -> Result<CtapReply, FidoError> {
        match self {
            Self::Hid(channel) => channel.ctap2(command, cbor, exchange),
            Self::Nfc(channel) => channel.ctap2(command, cbor, exchange),
            Self::Ble(channel) => channel.ctap2(command, cbor, exchange),
        }
    }
}

/// The USB keys, then the NFC keys, then the BLE keys; a failing transport lists none.
pub fn all_keys<K: SecurityKeys>(keys: &K) -> Vec<KeyRef> {
    let mut all: Vec<KeyRef> = keys
        .list()
        .inspect_err(|error| tracing::debug!(%error, "USB security keys could not be listed"))
        .unwrap_or_default()
        .into_iter()
        .map(KeyRef::Hid)
        .collect();
    all.extend(nfc_keys(keys).into_iter().map(KeyRef::Nfc));
    all.extend(ble_keys(keys).into_iter().map(KeyRef::Ble));
    all
}

/// The NFC keys on readers; without pcscd there are none.
pub fn nfc_keys<K: SecurityKeys>(keys: &K) -> Vec<NfcDeviceInfo> {
    keys.list_nfc()
        .inspect_err(|error| tracing::debug!(%error, "NFC security keys could not be listed"))
        .unwrap_or_default()
}

/// The paired BLE keys; without a system bus or bluetoothd there are none.
pub fn ble_keys<K: SecurityKeys>(keys: &K) -> Vec<BleDeviceInfo> {
    keys.list_ble()
        .inspect_err(|error| tracing::debug!(%error, "BLE security keys could not be listed"))
        .unwrap_or_default()
}

/// Opens keys within one deadline, stopping when `cancelled` is set.
pub struct KeyOpener<'a, K> {
    keys: &'a K,
    deadline: Instant,
    cancelled: Option<&'a AtomicBool>,
}

impl<'a, K: SecurityKeys> KeyOpener<'a, K> {
    pub fn new(keys: &'a K, deadline: Instant, cancelled: Option<&'a AtomicBool>) -> Self {
        Self {
            keys,
            deadline,
            cancelled,
        }
    }

    /// The time left; [`FidoError::Timeout`] once the deadline has passed.
    pub fn remaining(&self) -> Result<Duration, FidoError> {
        match self.deadline.checked_duration_since(Instant::now()) {
            Some(remaining) if !remaining.is_zero() => Ok(remaining),
            _ => Err(FidoError::Timeout),
        }
    }

    fn stopped(&self) -> bool {
        self.cancelled
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// Opens the USB key at `path` and allocates a CTAPHID channel on it.
    pub fn open_hid(&self, path: &str) -> Result<CtapHid<K::Io>, FidoError> {
        CtapHid::open(self.keys.open(path)?)
    }

    /// Opens a channel to `key`; a BLE key may take the time left to connect.
    pub fn open(&self, key: &KeyRef) -> Result<Channel<K>, FidoError> {
        Ok(match key {
            KeyRef::Hid(device) => Channel::Hid(self.open_hid(&device.path)?),
            KeyRef::Nfc(device) => {
                Channel::Nfc(NfcChannel::open(self.keys.open_nfc(&device.reader)?)?)
            }
            KeyRef::Ble(device) => {
                let link = self.keys.open_ble(
                    &device.path,
                    Limits {
                        timeout: self.remaining()?,
                        cancelled: self.cancelled,
                    },
                )?;
                Channel::Ble(BleChannel::open(link)?)
            }
        })
    }

    /// The key to use: the only USB key or the one the user touches (`on_event` hears when the
    /// keys wait for the touch); without USB keys, the first NFC key on a reader; without
    /// either, the first paired BLE key that connects. `None` when there is no key at all.
    pub fn first(
        &self,
        on_event: Option<&mut dyn FnMut(Selecting)>,
    ) -> Result<Option<(KeyRef, Channel<K>)>, FidoError> {
        let devices = self.keys.list()?;
        tracing::debug!(keys = devices.len(), "USB security keys connected");
        if !devices.is_empty() {
            let (device, channel) = self.select_hid(devices, on_event)?;
            return Ok(Some((KeyRef::Hid(device), Channel::Hid(channel))));
        }
        let readers = nfc_keys(self.keys);
        tracing::debug!(keys = readers.len(), "NFC security keys on readers");
        for device in readers {
            let key = KeyRef::Nfc(device);
            match self.open(&key) {
                Ok(channel) => return Ok(Some((key, channel))),
                Err(error) => tracing::debug!(%error, "an NFC security key could not be opened"),
            }
        }
        let paired = ble_keys(self.keys);
        tracing::debug!(keys = paired.len(), "paired BLE security keys");
        for device in paired {
            if self.stopped() {
                return Err(FidoError::Cancelled);
            }
            let key = KeyRef::Ble(device);
            match self.open(&key) {
                Ok(channel) => return Ok(Some((key, channel))),
                Err(error) => tracing::debug!(%error, "a BLE security key could not be opened"),
            }
        }
        Ok(None)
    }

    fn select_hid(
        &self,
        devices: Vec<HidDeviceInfo>,
        on_event: Option<&mut dyn FnMut(Selecting)>,
    ) -> Result<(HidDeviceInfo, CtapHid<K::Io>), FidoError> {
        let mut opened = Vec::new();
        let mut last_error = FidoError::NoDevice;
        for device in devices {
            match self.open_hid(&device.path) {
                Ok(channel) => opened.push((device, channel)),
                Err(error) => {
                    tracing::debug!(%error, "a security key could not be opened");
                    last_error = error;
                }
            }
        }
        if opened.len() <= 1 {
            return opened.pop().ok_or(last_error);
        }
        let (devices, mut channels): (Vec<_>, Vec<_>) = opened.into_iter().unzip();
        let index = select_by_touch(
            &mut channels,
            Selection {
                timeout: self.remaining()?,
                cancelled: self.cancelled,
                // Shortens the observer's lifetime to the selection's.
                on_event: on_event.map(|observer| -> &mut dyn FnMut(Selecting) { observer }),
            },
        )?;
        let device = devices.into_iter().nth(index);
        let channel = channels.into_iter().nth(index);
        device.zip(channel).ok_or(FidoError::NoDevice)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::*;
    use crate::ble::fake::FakeLink;
    use crate::ctaphid::fake::{CID, packets};
    use crate::ctaphid::{REPORT_SIZE, cmd};
    use crate::nfc::fake::{ScriptedCard, with_sw};

    /// A USB key that allocates a channel and answers every CTAP2 command with `answer`, or
    /// never answers when it is `None`.
    struct VirtualUsb {
        answer: Option<u8>,
        outgoing: VecDeque<[u8; REPORT_SIZE]>,
    }

    impl HidIo for VirtualUsb {
        fn write_report(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), FidoError> {
            match report[4] {
                cmd::INIT => {
                    let mut data = report[7..15].to_vec();
                    data.extend_from_slice(&CID);
                    data.extend_from_slice(&[2, 1, 0, 0, 5]);
                    self.outgoing.extend(packets([0xFF; 4], cmd::INIT, &data));
                }
                cmd::CBOR => {
                    if let Some(status) = self.answer {
                        self.outgoing.extend(packets(CID, cmd::CBOR, &[status]));
                    }
                }
                _ => {}
            }
            Ok(())
        }

        fn read_report(
            &mut self,
            timeout: Duration,
        ) -> Result<Option<[u8; REPORT_SIZE]>, FidoError> {
            let next = self.outgoing.pop_front();
            if next.is_none() {
                std::thread::sleep(timeout.min(Duration::from_millis(1)));
            }
            Ok(next)
        }
    }

    #[derive(Clone, Copy)]
    enum Usb {
        Answering(u8),
        Silent,
        Unopenable,
    }

    /// Virtual keys on every transport; NFC and BLE keys open when `true`.
    #[derive(Default)]
    struct Keys {
        usb: Vec<Usb>,
        usb_unlisted: bool,
        nfc: Vec<bool>,
        nfc_unlisted: bool,
        ble: Vec<bool>,
        opened: Mutex<Vec<String>>,
    }

    impl Keys {
        fn opened(&self) -> Vec<String> {
            self.opened.lock().expect("opened").clone()
        }

        fn record(&self, what: String) {
            self.opened.lock().expect("opened").push(what);
        }
    }

    impl SecurityKeys for Keys {
        type Io = VirtualUsb;
        type Card = ScriptedCard;
        type Ble = FakeLink;

        fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError> {
            if self.usb_unlisted {
                return Err(FidoError::Backend("HID unavailable".into()));
            }
            Ok((0..self.usb.len())
                .map(|index| HidDeviceInfo {
                    path: format!("usb{index}"),
                    vendor_id: 0x1050,
                    product_id: 0x0407,
                    product: format!("Key {index}"),
                })
                .collect())
        }

        fn open(&self, path: &str) -> Result<VirtualUsb, FidoError> {
            self.record(path.to_owned());
            let index: usize = path["usb".len()..].parse().expect("index");
            let answer = match self.usb[index] {
                Usb::Answering(status) => Some(status),
                Usb::Silent => None,
                Usb::Unopenable => return Err(FidoError::Backend("access denied".into())),
            };
            Ok(VirtualUsb {
                answer,
                outgoing: VecDeque::new(),
            })
        }

        fn pin_token(&self, _path: &str, _pin: &str) -> Result<PinToken, FidoError> {
            Err(FidoError::Backend("not here".into()))
        }

        fn list_nfc(&self) -> Result<Vec<NfcDeviceInfo>, FidoError> {
            if self.nfc_unlisted {
                return Err(FidoError::Backend("no pcscd".into()));
            }
            Ok((0..self.nfc.len())
                .map(|index| NfcDeviceInfo {
                    reader: format!("reader{index}"),
                })
                .collect())
        }

        fn open_nfc(&self, reader: &str) -> Result<ScriptedCard, FidoError> {
            self.record(reader.to_owned());
            let index: usize = reader["reader".len()..].parse().expect("index");
            Ok(ScriptedCard::answering([if self.nfc[index] {
                with_sw(b"FIDO_2_0", 0x9000)
            } else {
                with_sw(&[], 0x6A82)
            }]))
        }

        fn list_ble(&self) -> Result<Vec<BleDeviceInfo>, FidoError> {
            Ok((0..self.ble.len())
                .map(|index| BleDeviceInfo {
                    path: format!("ble{index}"),
                    address: format!("C0:FF:EE:00:00:{index:02X}"),
                    name: format!("BLE {index}"),
                    connected: true,
                })
                .collect())
        }

        fn open_ble(&self, path: &str, _limits: Limits<'_>) -> Result<FakeLink, FidoError> {
            self.record(path.to_owned());
            let index: usize = path["ble".len()..].parse().expect("index");
            let link = FakeLink::new(64);
            Ok(if self.ble[index] {
                link
            } else {
                FakeLink {
                    revisions: vec![0x80],
                    ..link
                }
            })
        }
    }

    fn first(keys: &Keys) -> Result<Option<KeyRef>, FidoError> {
        first_with(keys, None, None)
    }

    fn first_with(
        keys: &Keys,
        cancelled: Option<&AtomicBool>,
        on_event: Option<&mut dyn FnMut(Selecting)>,
    ) -> Result<Option<KeyRef>, FidoError> {
        let deadline = Instant::now() + Duration::from_secs(1);
        KeyOpener::new(keys, deadline, cancelled)
            .first(on_event)
            .map(|found| found.map(|(key, _)| key))
    }

    fn path(key: Option<KeyRef>) -> String {
        match key.expect("a key") {
            KeyRef::Hid(device) => device.path,
            KeyRef::Nfc(device) => device.reader,
            KeyRef::Ble(device) => device.path,
        }
    }

    #[test]
    fn a_usb_key_comes_before_nfc_and_ble_keys() {
        let keys = Keys {
            usb: vec![Usb::Silent],
            nfc: vec![true],
            ble: vec![true],
            ..Keys::default()
        };
        assert_eq!(path(first(&keys).expect("found")), "usb0");
        assert_eq!(keys.opened(), ["usb0"], "nothing else is opened");
    }

    #[test]
    fn without_usb_keys_the_first_nfc_key_that_opens_is_used() {
        let keys = Keys {
            nfc: vec![false, true],
            ble: vec![true],
            ..Keys::default()
        };
        assert_eq!(path(first(&keys).expect("found")), "reader1");
        assert_eq!(keys.opened(), ["reader0", "reader1"]);
    }

    #[test]
    fn without_usb_or_nfc_keys_the_first_ble_key_that_connects_is_used() {
        let keys = Keys {
            nfc: vec![false],
            ble: vec![false, true],
            ..Keys::default()
        };
        assert_eq!(path(first(&keys).expect("found")), "ble1");
        assert_eq!(keys.opened(), ["reader0", "ble0", "ble1"]);
    }

    #[test]
    fn an_nfc_transport_that_cannot_be_listed_falls_through_to_ble() {
        let keys = Keys {
            nfc_unlisted: true,
            ble: vec![true],
            ..Keys::default()
        };
        assert_eq!(path(first(&keys).expect("found")), "ble0");
    }

    #[test]
    fn no_key_anywhere_is_none() {
        assert_eq!(first(&Keys::default()), Ok(None));
    }

    #[test]
    fn a_usb_listing_that_fails_is_an_error_but_lists_no_keys_in_all_keys() {
        let keys = Keys {
            usb_unlisted: true,
            nfc: vec![true],
            ..Keys::default()
        };
        assert_eq!(
            first(&keys),
            Err(FidoError::Backend("HID unavailable".into()))
        );
        assert_eq!(
            all_keys(&keys),
            [KeyRef::Nfc(NfcDeviceInfo {
                reader: "reader0".into()
            })]
        );
    }

    #[test]
    fn a_usb_key_that_cannot_be_opened_reports_why() {
        let keys = Keys {
            usb: vec![Usb::Unopenable],
            nfc: vec![true],
            ..Keys::default()
        };
        assert_eq!(
            first(&keys),
            Err(FidoError::Backend("access denied".into()))
        );
    }

    #[test]
    fn several_usb_keys_are_narrowed_to_the_touched_one() {
        let keys = Keys {
            usb: vec![Usb::Silent, Usb::Answering(0), Usb::Unopenable],
            ..Keys::default()
        };
        let mut events = Vec::new();
        let mut observe = |event| events.push(event);
        let found = first_with(&keys, None, Some(&mut observe));
        assert_eq!(path(found.expect("found")), "usb1");
        assert_eq!(events, [Selecting::TouchRequested]);
    }

    #[test]
    fn a_cancel_stops_before_a_ble_key_is_connected() {
        let keys = Keys {
            ble: vec![true],
            ..Keys::default()
        };
        let flag = AtomicBool::new(true);
        assert_eq!(
            first_with(&keys, Some(&flag), None),
            Err(FidoError::Cancelled)
        );
        assert!(keys.opened().is_empty());
    }

    #[test]
    fn all_keys_lists_usb_then_nfc_then_ble() {
        let keys = Keys {
            usb: vec![Usb::Silent],
            nfc: vec![true],
            ble: vec![true],
            ..Keys::default()
        };
        let transports: Vec<&str> = all_keys(&keys)
            .iter()
            .map(|key| match key {
                KeyRef::Hid(_) => "usb",
                KeyRef::Nfc(_) => "nfc",
                KeyRef::Ble(_) => "ble",
            })
            .collect();
        assert_eq!(transports, ["usb", "nfc", "ble"]);
        assert!(keys.opened().is_empty(), "listing opens nothing");
    }
}
