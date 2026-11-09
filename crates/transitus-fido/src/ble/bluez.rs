//! BLE security keys through BlueZ (`org.bluez` on the system D-Bus).
//!
//! Only keys the user has paired in the desktop's Bluetooth settings are used: pairing (and any
//! passkey it asks for) is the desktop agent's business, and an unpaired key nearby is never
//! connected to. A paired key that is not connected is connected when a link opens and
//! disconnected again when the link ends; one that was connected already stays as it was.
//!
//! [`list_keys`] reads BlueZ's object tree once. [`BluezLink::open`] resolves the FIDO service's
//! characteristics, subscribes to `PropertiesChanged` of fidoStatus and turns its notifications
//! on (`StartNotify`); each notified `Value` is one fragment. Without a system bus or without
//! bluetoothd there are simply no BLE keys.
//!
//! zbus runs its connection on its own thread, so the blocking calls here only wait for its
//! futures ([`block_until`]) and never need an async runtime of the caller.

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use futures_core::Stream;
use zbus::Connection;
use zbus::fdo::PropertiesProxy;
use zbus::fdo::{ManagedObjects, ObjectManagerProxy, PropertiesChanged, PropertiesChangedStream};
use zbus::proxy::CacheProperties;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use super::{
    BleDeviceInfo, BleIo, CONTROL_POINT_LENGTH_UUID, CONTROL_POINT_UUID,
    SERVICE_REVISION_BITFIELD_UUID, SERVICE_UUID, STATUS_UUID,
};
use crate::FidoError;
use crate::ctap::Limits;

const BLUEZ: &str = "org.bluez";
const DEVICE: &str = "org.bluez.Device1";
const GATT_SERVICE: &str = "org.bluez.GattService1";
const GATT_CHARACTERISTIC: &str = "org.bluez.GattCharacteristic1";

/// How long connecting to the bus and reading BlueZ's objects may take.
const BUS_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a paired key may take to connect, the user waking it included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long BlueZ may take to resolve the services of a key it just connected.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// How often `ServicesResolved` is read while BlueZ resolves.
const RESOLVE_POLL: Duration = Duration::from_millis(100);
/// How long one characteristic read or write may take.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the clean-up of a link may hold its thread.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
/// How often a wait looks at the cancel flag.
const CANCEL_POLL: Duration = Duration::from_millis(100);
/// Notifications zbus keeps until they are read; an answer of 64 KiB in 20-byte fragments is
/// about 3,500 of them.
const MAX_QUEUED: usize = 4096;

#[zbus::proxy(
    interface = "org.bluez.Device1",
    default_service = "org.bluez",
    gen_blocking = false
)]
trait Device {
    fn connect(&self) -> zbus::Result<()>;

    fn disconnect(&self) -> zbus::Result<()>;

    #[zbus(property)]
    fn services_resolved(&self) -> zbus::Result<bool>;
}

#[zbus::proxy(
    interface = "org.bluez.GattCharacteristic1",
    default_service = "org.bluez",
    gen_blocking = false
)]
trait Characteristic {
    fn read_value(&self, options: HashMap<&str, Value<'_>>) -> zbus::Result<Vec<u8>>;

    fn write_value(&self, value: &[u8], options: HashMap<&str, Value<'_>>) -> zbus::Result<()>;

    fn start_notify(&self) -> zbus::Result<()>;

    fn stop_notify(&self) -> zbus::Result<()>;
}

/// The bus BlueZ is reached on.
#[derive(Clone, Debug)]
pub enum Bus {
    System,
    /// A D-Bus address, for tests.
    Address(String),
}

impl Bus {
    async fn connect(&self) -> zbus::Result<Connection> {
        let builder = match self {
            Self::System => zbus::connection::Builder::system()?,
            Self::Address(address) => zbus::connection::Builder::address(address.as_str())?,
        };
        builder.max_queued(MAX_QUEUED).build().await
    }
}

/// Why a [`block_until`] gave up.
#[derive(Debug, PartialEq, Eq)]
enum Interrupted {
    TimedOut,
    Cancelled,
}

impl From<Interrupted> for FidoError {
    fn from(interrupted: Interrupted) -> Self {
        match interrupted {
            Interrupted::TimedOut => Self::Timeout,
            Interrupted::Cancelled => Self::Cancelled,
        }
    }
}

/// Wakes the thread that waits in [`block_until`].
struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Polls `future` on this thread until it completes, `deadline` passes or `cancelled` is set.
fn block_until<F: Future>(
    future: F,
    deadline: Instant,
    cancelled: Option<&AtomicBool>,
) -> Result<F::Output, Interrupted> {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return Ok(output);
        }
        if cancelled.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err(Interrupted::Cancelled);
        }
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
        else {
            return Err(Interrupted::TimedOut);
        };
        // Spurious wake-ups only cost one more poll.
        thread::park_timeout(match cancelled {
            Some(_) => remaining.min(CANCEL_POLL),
            None => remaining,
        });
    }
}

fn backend(what: &str, error: impl std::fmt::Display) -> FidoError {
    FidoError::Backend(format!("BlueZ: {what}: {error}"))
}

/// Whether `error` says that nobody serves `org.bluez`.
fn no_bluez(error: &zbus::fdo::Error) -> bool {
    matches!(
        error,
        zbus::fdo::Error::ServiceUnknown(_) | zbus::fdo::Error::NameHasNoOwner(_)
    )
}

/// The paired BLE FIDO keys BlueZ knows now. Blocking.
pub fn list_keys() -> Result<Vec<BleDeviceInfo>, FidoError> {
    list_keys_on(&Bus::System)
}

/// [`list_keys`] on `bus`.
pub fn list_keys_on(bus: &Bus) -> Result<Vec<BleDeviceInfo>, FidoError> {
    let deadline = Instant::now() + BUS_TIMEOUT;
    let Ok(Ok(connection)) = block_until(bus.connect(), deadline, None) else {
        return Ok(Vec::new());
    };
    match block_until(managed_objects(&connection), deadline, None)? {
        Ok(objects) => Ok(fido_devices(&objects)),
        Err(error) if no_bluez(&error) => Ok(Vec::new()),
        Err(error) => Err(backend("the devices could not be listed", error)),
    }
}

async fn managed_objects(connection: &Connection) -> zbus::fdo::Result<ManagedObjects> {
    ObjectManagerProxy::builder(connection)
        .destination(BLUEZ)?
        .path("/")?
        .cache_properties(CacheProperties::No)
        .build()
        .await?
        .get_managed_objects()
        .await
}

type Properties = HashMap<String, OwnedValue>;

fn interface<'o>(
    objects: &'o ManagedObjects,
    path: &OwnedObjectPath,
    name: &str,
) -> Option<&'o Properties> {
    objects
        .get(path)?
        .iter()
        .find_map(|(interface, properties)| (interface.as_str() == name).then_some(properties))
}

fn flag(properties: &Properties, name: &str) -> bool {
    properties
        .get(name)
        .and_then(|value| bool::try_from(value).ok())
        .unwrap_or(false)
}

fn text<'p>(properties: &'p Properties, name: &str) -> Option<&'p str> {
    match &**properties.get(name)? {
        Value::Str(text) => Some(text.as_str()),
        _ => None,
    }
}

fn object_path<'p>(properties: &'p Properties, name: &str) -> Option<&'p str> {
    match &**properties.get(name)? {
        Value::ObjectPath(path) => Some(path.as_str()),
        _ => None,
    }
}

fn is_fido_service(uuid: &str) -> bool {
    uuid.eq_ignore_ascii_case(SERVICE_UUID)
}

/// Whether the device's `UUIDs` or `ServiceData` name the FIDO service.
fn offers_fido(properties: &Properties) -> bool {
    let in_uuids = match properties.get("UUIDs").map(|value| &**value) {
        Some(Value::Array(uuids)) => uuids
            .iter()
            .any(|uuid| matches!(uuid, Value::Str(uuid) if is_fido_service(uuid.as_str()))),
        _ => false,
    };
    let in_service_data = match properties.get("ServiceData").map(|value| &**value) {
        Some(Value::Dict(data)) => data
            .iter()
            .any(|(uuid, _)| matches!(uuid, Value::Str(uuid) if is_fido_service(uuid.as_str()))),
        _ => false,
    };
    in_uuids || in_service_data
}

/// The paired devices among `objects` that offer the FIDO service, by object path.
fn fido_devices(objects: &ManagedObjects) -> Vec<BleDeviceInfo> {
    let mut devices: Vec<BleDeviceInfo> = objects
        .keys()
        .filter_map(|path| {
            let device = interface(objects, path, DEVICE)?;
            let paired = flag(device, "Paired") || flag(device, "Bonded");
            if !paired || !offers_fido(device) {
                return None;
            }
            let address = text(device, "Address").unwrap_or_default().to_owned();
            let name = text(device, "Alias")
                .or_else(|| text(device, "Name"))
                .unwrap_or(&address)
                .to_owned();
            Some(BleDeviceInfo {
                path: path.as_str().to_owned(),
                address,
                name,
                connected: flag(device, "Connected"),
            })
        })
        .collect();
    devices.sort_by(|a, b| a.path.cmp(&b.path));
    devices
}

/// The object paths of the FIDO characteristics of one device.
#[derive(Debug, PartialEq, Eq)]
struct Characteristics {
    control_point: String,
    status: String,
    control_point_length: String,
    service_revision: String,
}

/// The FIDO characteristics of the device at `device`; `None` until BlueZ has resolved them, or
/// when the device has no FIDO2-capable service (no fidoServiceRevisionBitfield: U2F 1.0 only).
fn characteristics(objects: &ManagedObjects, device: &str) -> Option<Characteristics> {
    let mut services: Vec<&OwnedObjectPath> = objects
        .keys()
        .filter(|path| {
            interface(objects, path, GATT_SERVICE).is_some_and(|service| {
                object_path(service, "Device") == Some(device)
                    && text(service, "UUID").is_some_and(is_fido_service)
            })
        })
        .collect();
    services.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    services.into_iter().find_map(|service| {
        let mut found: HashMap<String, String> = HashMap::new();
        for path in objects.keys() {
            let Some(characteristic) = interface(objects, path, GATT_CHARACTERISTIC) else {
                continue;
            };
            if object_path(characteristic, "Service") != Some(service.as_str()) {
                continue;
            }
            if let Some(uuid) = text(characteristic, "UUID") {
                found.insert(uuid.to_ascii_lowercase(), path.as_str().to_owned());
            }
        }
        Some(Characteristics {
            control_point: found.remove(CONTROL_POINT_UUID)?,
            status: found.remove(STATUS_UUID)?,
            control_point_length: found.remove(CONTROL_POINT_LENGTH_UUID)?,
            service_revision: found.remove(SERVICE_REVISION_BITFIELD_UUID)?,
        })
    })
}

/// The bytes of a `Value` change of a GATT characteristic.
fn notified_value(signal: &PropertiesChanged) -> Option<Vec<u8>> {
    let args = signal.args().ok()?;
    if args.interface_name().as_str() != GATT_CHARACTERISTIC {
        return None;
    }
    match args.changed_properties().get("Value")? {
        Value::Array(bytes) => bytes
            .iter()
            .map(|byte| match byte {
                Value::U8(byte) => Some(*byte),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

/// The FIDO characteristics of one connected, paired key.
pub struct BluezLink {
    device: DeviceProxy<'static>,
    control_point: CharacteristicProxy<'static>,
    status: CharacteristicProxy<'static>,
    control_point_length: CharacteristicProxy<'static>,
    service_revision: CharacteristicProxy<'static>,
    notifications: PropertiesChangedStream,
    /// Connected by this link, so disconnected when it ends.
    connected_here: bool,
}

impl BluezLink {
    /// Connects to the paired key at the BlueZ object `path` if it is not connected, and turns
    /// its fidoStatus notifications on. [`FidoError::NoDevice`] when BlueZ has no paired FIDO
    /// key there.
    pub fn open(path: &str, limits: Limits<'_>) -> Result<Self, FidoError> {
        Self::open_on(&Bus::System, path, limits)
    }

    /// [`BluezLink::open`] on `bus`.
    pub fn open_on(bus: &Bus, path: &str, limits: Limits<'_>) -> Result<Self, FidoError> {
        let end = Instant::now() + limits.timeout;
        let cancelled = limits.cancelled;
        let within = |limit: Duration| end.min(Instant::now() + limit);
        let connection = block_until(bus.connect(), within(BUS_TIMEOUT), cancelled)?
            .map_err(|error| backend("no system bus", error))?;
        let objects = block_until(managed_objects(&connection), within(BUS_TIMEOUT), cancelled)?
            .map_err(|error| match error {
                error if no_bluez(&error) => FidoError::NoDevice,
                error => backend("the devices could not be listed", error),
            })?;
        let known = fido_devices(&objects)
            .into_iter()
            .find(|device| device.path == path)
            .ok_or(FidoError::NoDevice)?;
        let device_path = OwnedObjectPath::try_from(path)
            .map_err(|error| backend("an invalid device path", error))?;
        let device = block_until(
            DeviceProxy::builder(&connection)
                .path(device_path)
                .map_err(|error| backend("an invalid device path", error))?
                .cache_properties(CacheProperties::No)
                .build(),
            within(BUS_TIMEOUT),
            cancelled,
        )?
        .map_err(|error| backend("the device", error))?;

        let mut connected_here = false;
        if !known.connected {
            match block_until(device.connect(), within(CONNECT_TIMEOUT), cancelled) {
                Ok(Ok(())) => connected_here = true,
                Ok(Err(error)) => return Err(backend("the key did not connect", error)),
                Err(interrupted) => {
                    // BlueZ keeps trying to connect until told otherwise.
                    let _ = block_until(device.disconnect(), within(CLOSE_TIMEOUT), None);
                    return Err(interrupted.into());
                }
            }
        }
        let opened = Self::resolve(&connection, &device, path, end, cancelled);
        if opened.is_err() && connected_here {
            let _ = block_until(device.disconnect(), within(CLOSE_TIMEOUT), None);
        }
        let (characteristics, notifications) = opened?;
        let [
            control_point,
            status,
            control_point_length,
            service_revision,
        ] = characteristics;
        Ok(Self {
            device,
            control_point,
            status,
            control_point_length,
            service_revision,
            notifications,
            connected_here,
        })
    }

    /// Waits for BlueZ to resolve the key's services, then builds the characteristic proxies and
    /// turns the notifications on.
    fn resolve(
        connection: &Connection,
        device: &DeviceProxy<'static>,
        path: &str,
        end: Instant,
        cancelled: Option<&AtomicBool>,
    ) -> Result<([CharacteristicProxy<'static>; 4], PropertiesChangedStream), FidoError> {
        let resolve_end = end.min(Instant::now() + RESOLVE_TIMEOUT);
        let within = |limit: Duration| resolve_end.min(Instant::now() + limit);
        let found = loop {
            let resolved = block_until(device.services_resolved(), within(BUS_TIMEOUT), cancelled)?
                .unwrap_or(false);
            if resolved {
                let objects =
                    block_until(managed_objects(connection), within(BUS_TIMEOUT), cancelled)?
                        .map_err(|error| backend("the services could not be listed", error))?;
                break characteristics(&objects, path).ok_or(FidoError::NoDevice)?;
            }
            if cancelled.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                return Err(FidoError::Cancelled);
            }
            if Instant::now() >= resolve_end {
                return Err(FidoError::Timeout);
            }
            thread::sleep(RESOLVE_POLL);
        };

        let proxy = |path: String| -> Result<CharacteristicProxy<'static>, FidoError> {
            let path = OwnedObjectPath::try_from(path)
                .map_err(|error| backend("an invalid characteristic path", error))?;
            block_until(
                CharacteristicProxy::builder(connection)
                    .path(path)
                    .map_err(|error| backend("an invalid characteristic path", error))?
                    .cache_properties(CacheProperties::No)
                    .build(),
                within(BUS_TIMEOUT),
                cancelled,
            )?
            .map_err(|error| backend("a characteristic", error))
        };
        let status_path = found.status.clone();
        let characteristics = [
            proxy(found.control_point)?,
            proxy(found.status)?,
            proxy(found.control_point_length)?,
            proxy(found.service_revision)?,
        ];

        // Subscribed before notifications start, so the first one is not missed.
        let notifications = block_until(
            async {
                PropertiesProxy::builder(connection)
                    .destination(BLUEZ)?
                    .path(status_path)?
                    .cache_properties(CacheProperties::No)
                    .build()
                    .await?
                    .receive_properties_changed()
                    .await
            },
            within(BUS_TIMEOUT),
            cancelled,
        )?
        .map_err(|error| backend("no status notifications", error))?;
        block_until(
            characteristics[1].start_notify(),
            within(IO_TIMEOUT),
            cancelled,
        )?
        .map_err(|error| backend("the status notifications did not start", error))?;
        Ok((characteristics, notifications))
    }

    fn read(characteristic: &CharacteristicProxy<'_>, what: &str) -> Result<Vec<u8>, FidoError> {
        block_until(
            characteristic.read_value(HashMap::new()),
            Instant::now() + IO_TIMEOUT,
            None,
        )?
        .map_err(|error| backend(what, error))
    }

    fn write(
        characteristic: &CharacteristicProxy<'_>,
        value: &[u8],
        what: &str,
    ) -> Result<(), FidoError> {
        block_until(
            characteristic.write_value(value, HashMap::new()),
            Instant::now() + IO_TIMEOUT,
            None,
        )?
        .map_err(|error| backend(what, error))
    }
}

impl BleIo for BluezLink {
    fn read_control_point_length(&mut self) -> Result<Vec<u8>, FidoError> {
        Self::read(
            &self.control_point_length,
            "the control point length could not be read",
        )
    }

    fn read_service_revision(&mut self) -> Result<Vec<u8>, FidoError> {
        Self::read(
            &self.service_revision,
            "the service revision could not be read",
        )
    }

    fn write_service_revision(&mut self, revision: u8) -> Result<(), FidoError> {
        Self::write(
            &self.service_revision,
            &[revision],
            "the service revision could not be selected",
        )
    }

    fn write_control_point(&mut self, fragment: &[u8]) -> Result<(), FidoError> {
        Self::write(
            &self.control_point,
            fragment,
            "the control point could not be written",
        )
    }

    fn receive_status(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, FidoError> {
        let deadline = Instant::now() + timeout;
        loop {
            let next = poll_fn(|context| Pin::new(&mut self.notifications).poll_next(context));
            match block_until(next, deadline, None) {
                Err(_) => return Ok(None),
                Ok(None) => {
                    return Err(FidoError::Backend(
                        "BlueZ: the status notifications ended".into(),
                    ));
                }
                Ok(Some(signal)) => {
                    if let Some(fragment) = notified_value(&signal) {
                        return Ok(Some(fragment));
                    }
                }
            }
        }
    }
}

impl Drop for BluezLink {
    fn drop(&mut self) {
        let _ = block_until(
            self.status.stop_notify(),
            Instant::now() + CLOSE_TIMEOUT,
            None,
        );
        if self.connected_here {
            let _ = block_until(
                self.device.disconnect(),
                Instant::now() + CLOSE_TIMEOUT,
                None,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use zbus::names::OwnedInterfaceName;
    use zbus::zvariant::{Array, Dict, ObjectPath, Signature, Str};

    use super::*;

    fn owned(value: Value<'_>) -> OwnedValue {
        value.try_to_owned().expect("owned")
    }

    fn uuids(list: &[&str]) -> OwnedValue {
        let mut array = Array::new(&Signature::Str);
        for uuid in list {
            array
                .append(Value::Str(Str::from(uuid.to_string())))
                .expect("a string");
        }
        owned(Value::Array(array))
    }

    fn path(text: &str) -> OwnedValue {
        owned(Value::ObjectPath(ObjectPath::try_from(text).expect("path")))
    }

    fn string(text: &str) -> OwnedValue {
        owned(Value::Str(Str::from(text.to_string())))
    }

    fn put(
        objects: &mut ManagedObjects,
        object: &str,
        name: &str,
        properties: Vec<(&str, OwnedValue)>,
    ) {
        objects
            .entry(OwnedObjectPath::try_from(object).expect("path"))
            .or_default()
            .insert(
                OwnedInterfaceName::try_from(name).expect("interface"),
                properties
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), value))
                    .collect(),
            );
    }

    const KEY: &str = "/org/bluez/hci0/dev_C0_FF_EE_00_00_01";

    fn device(objects: &mut ManagedObjects, object: &str, paired: bool, uuids_of: OwnedValue) {
        put(
            objects,
            object,
            DEVICE,
            vec![
                ("Address", string("C0:FF:EE:00:00:01")),
                ("Name", string("FIDO key")),
                ("Paired", OwnedValue::from(paired)),
                ("Connected", OwnedValue::from(false)),
                ("UUIDs", uuids_of),
            ],
        );
    }

    fn fido_service(objects: &mut ManagedObjects, device_path: &str, uuids: &[&str]) {
        let service = format!("{device_path}/service000c");
        put(
            objects,
            &service,
            GATT_SERVICE,
            vec![
                ("UUID", string(&SERVICE_UUID.to_uppercase())),
                ("Device", path(device_path)),
                ("Primary", OwnedValue::from(true)),
            ],
        );
        for (n, uuid) in uuids.iter().enumerate() {
            put(
                objects,
                &format!("{service}/char{n:04x}"),
                GATT_CHARACTERISTIC,
                vec![("UUID", string(uuid)), ("Service", path(&service))],
            );
        }
    }

    const ALL: [&str; 4] = [
        CONTROL_POINT_UUID,
        STATUS_UUID,
        CONTROL_POINT_LENGTH_UUID,
        SERVICE_REVISION_BITFIELD_UUID,
    ];

    #[test]
    fn only_paired_devices_offering_the_fido_service_are_keys() {
        let mut objects = ManagedObjects::new();
        put(
            &mut objects,
            "/org/bluez/hci0",
            "org.bluez.Adapter1",
            vec![],
        );
        device(
            &mut objects,
            KEY,
            true,
            uuids(&[SERVICE_UUID, "0000180a-0000-1000-8000-00805f9b34fb"]),
        );
        device(
            &mut objects,
            "/org/bluez/hci0/dev_02",
            false,
            uuids(&[SERVICE_UUID]),
        );
        device(
            &mut objects,
            "/org/bluez/hci0/dev_03",
            true,
            uuids(&["0000180f-0000-1000-8000-00805f9b34fb"]),
        );

        let keys = fido_devices(&objects);

        assert_eq!(
            keys,
            [BleDeviceInfo {
                path: KEY.to_owned(),
                address: "C0:FF:EE:00:00:01".to_owned(),
                name: "FIDO key".to_owned(),
                connected: false,
            }]
        );
    }

    #[test]
    fn the_alias_names_a_key_and_service_data_counts_as_offering_fido() {
        let mut objects = ManagedObjects::new();
        let mut data = Dict::new(&Signature::Str, &Signature::Variant);
        data.append(
            Value::Str(Str::from(SERVICE_UUID.to_uppercase())),
            Value::Value(Box::new(Value::U8(0x80))),
        )
        .expect("entry");
        put(
            &mut objects,
            KEY,
            DEVICE,
            vec![
                ("Address", string("C0:FF:EE:00:00:01")),
                ("Name", string("FIDO key")),
                ("Alias", string("My key")),
                ("Bonded", OwnedValue::from(true)),
                ("Connected", OwnedValue::from(true)),
                ("ServiceData", owned(Value::Dict(data))),
            ],
        );

        let keys = fido_devices(&objects);

        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "My key");
        assert!(keys[0].connected);
    }

    #[test]
    fn the_four_characteristics_of_the_devices_fido_service_are_found() {
        let mut objects = ManagedObjects::new();
        device(&mut objects, KEY, true, uuids(&[SERVICE_UUID]));
        fido_service(&mut objects, KEY, &ALL);
        let other = "/org/bluez/hci0/dev_02";
        device(&mut objects, other, true, uuids(&[SERVICE_UUID]));
        fido_service(&mut objects, other, &ALL);

        let found = characteristics(&objects, KEY).expect("resolved");

        let service = format!("{KEY}/service000c");
        assert_eq!(
            found,
            Characteristics {
                control_point: format!("{service}/char0000"),
                status: format!("{service}/char0001"),
                control_point_length: format!("{service}/char0002"),
                service_revision: format!("{service}/char0003"),
            }
        );
    }

    #[test]
    fn a_service_without_the_revision_bitfield_or_not_yet_resolved_has_none() {
        let mut objects = ManagedObjects::new();
        device(&mut objects, KEY, true, uuids(&[SERVICE_UUID]));
        assert_eq!(characteristics(&objects, KEY), None, "not resolved yet");
        fido_service(&mut objects, KEY, &ALL[..3]);
        assert_eq!(characteristics(&objects, KEY), None, "U2F 1.0 only");
    }

    #[test]
    fn an_unreachable_bus_lists_no_keys_and_opens_none() {
        let bus = Bus::Address("tcp:host=127.0.0.1,port=1".to_owned());
        let started = Instant::now();
        assert_eq!(list_keys_on(&bus), Ok(Vec::new()));
        let opened = BluezLink::open_on(
            &bus,
            KEY,
            Limits {
                timeout: Duration::from_secs(5),
                cancelled: None,
            },
        );
        assert!(
            matches!(opened, Err(FidoError::Backend(_) | FidoError::Timeout)),
            "{:?}",
            opened.err()
        );
        assert!(started.elapsed() < BUS_TIMEOUT * 3);
    }

    #[test]
    fn a_link_can_move_to_the_blocking_pool() {
        fn send<T: Send + 'static>() {}
        send::<BluezLink>();
    }

    #[test]
    fn block_until_returns_the_output_or_gives_up() {
        assert_eq!(
            block_until(async { 7 }, Instant::now() + Duration::from_secs(1), None),
            Ok(7)
        );
        assert_eq!(
            block_until(
                std::future::pending::<()>(),
                Instant::now() + Duration::from_millis(20),
                None
            ),
            Err(Interrupted::TimedOut)
        );
        let flag = AtomicBool::new(true);
        assert_eq!(
            block_until(
                std::future::pending::<()>(),
                Instant::now() + Duration::from_secs(5),
                Some(&flag)
            ),
            Err(Interrupted::Cancelled)
        );
    }
}
