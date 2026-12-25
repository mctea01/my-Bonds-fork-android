//! Bluetooth Low Energy as a GATT central for the desktop wallet (btleplug: BlueZ over D-Bus on Linux, WinRT on
//! Windows, CoreBluetooth on macOS). The Kotlin side drives one peripheral at a time: the verifier side of the Bonds
//! link, and ISO/IEC 18013-5 where the computer is the central (reader with an mdoc peripheral server, or holder with
//! a reader peripheral). Phones keep their own platform stacks; on Android and iOS `ble_central_open` reports
//! `platform`.
//!
//! Every call blocks for at most its timeout, so the caller can poll from a worker thread and stop between calls.
//! Errors: `Unsupported` with `platform`, `no_adapter` or `permission`; `ResourceExhausted` with `timeout`;
//! otherwise `InvalidInput` with `ble: <detail>` (bad UUID, not connected, characteristic missing, stack error).

use crate::ZkError;
use std::sync::Arc;

/// Whether the adapter can be used now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BleAdapterState {
    PoweredOn,
    PoweredOff,
    Unknown,
}

/// One characteristic of the connected peripheral. `properties` holds btleplug's flags: 0x02 read, 0x04 write
/// without response, 0x08 write, 0x10 notify, 0x20 indicate.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BleCharacteristicInfo {
    pub service: String,
    pub uuid: String,
    pub properties: u8,
}

/// What happened on the connected peripheral since the last call.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum BleEvent {
    Notification { characteristic: String, value: Vec<u8> },
    Disconnected,
}

/// A GATT central on the computer's first Bluetooth adapter.
#[derive(uniffi::Object)]
pub struct BleCentral {
    inner: imp::Inner,
}

/// Opens the first adapter.
#[uniffi::export]
pub fn ble_central_open() -> Result<Arc<BleCentral>, ZkError> {
    Ok(Arc::new(BleCentral { inner: imp::Inner::open()? }))
}

#[uniffi::export]
impl BleCentral {
    pub fn state(&self) -> BleAdapterState {
        self.inner.state()
    }

    /// Scans (continuing an earlier scan) until a peripheral advertising `service` is seen, for at most `timeout_ms`;
    /// true when one was found and is now the selected peripheral.
    pub fn scan(&self, service: String, timeout_ms: u32) -> Result<bool, ZkError> {
        self.inner.scan(&service, timeout_ms)
    }

    pub fn stop_scan(&self) {
        self.inner.stop_scan()
    }

    /// Connects to the selected peripheral and starts collecting its notifications and disconnection.
    pub fn connect(&self, timeout_ms: u32) -> Result<(), ZkError> {
        self.inner.connect(timeout_ms)
    }

    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Discovers the services and lists every characteristic.
    pub fn discover(&self, timeout_ms: u32) -> Result<Vec<BleCharacteristicInfo>, ZkError> {
        self.inner.discover(timeout_ms)
    }

    /// The ATT MTU of the connection (23 when the stack does not say).
    pub fn mtu(&self) -> u16 {
        self.inner.mtu()
    }

    pub fn read(&self, service: String, characteristic: String, timeout_ms: u32) -> Result<Vec<u8>, ZkError> {
        self.inner.read(&service, &characteristic, timeout_ms)
    }

    pub fn write(&self, service: String, characteristic: String, value: Vec<u8>, with_response: bool, timeout_ms: u32) -> Result<(), ZkError> {
        self.inner.write(&service, &characteristic, value, with_response, timeout_ms)
    }

    /// Enables notifications (or indications) of the characteristic.
    pub fn subscribe(&self, service: String, characteristic: String, timeout_ms: u32) -> Result<(), ZkError> {
        self.inner.subscribe(&service, &characteristic, timeout_ms)
    }

    /// The next notification or the disconnection, waiting at most `timeout_ms`; none when nothing came.
    pub fn next_event(&self, timeout_ms: u32) -> Option<BleEvent> {
        self.inner.next_event(timeout_ms)
    }

    pub fn disconnect(&self) {
        self.inner.disconnect()
    }
}

fn failed(detail: impl std::fmt::Display) -> ZkError {
    ZkError::InvalidInput { reason: format!("ble: {detail}") }
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
mod imp {
    use super::{failed, BleAdapterState, BleCharacteristicInfo, BleEvent};
    use crate::ZkError;
    use btleplug::api::{Central, CentralEvent, CentralState, Characteristic, Manager as _, Peripheral as _, ScanFilter, WriteType};
    use btleplug::platform::{Adapter, Manager, Peripheral, PeripheralId};
    use futures::stream::{Stream, StreamExt};
    use std::pin::Pin;
    use std::str::FromStr;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::runtime::Runtime;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use uuid::Uuid;

    type Events = Pin<Box<dyn Stream<Item = CentralEvent> + Send>>;

    /// The connected peripheral and the tasks that fill its event queue.
    struct Link {
        peripheral: Peripheral,
        tasks: Vec<JoinHandle<()>>,
    }

    impl Drop for Link {
        fn drop(&mut self) {
            self.tasks.iter().for_each(|t| t.abort());
        }
    }

    pub struct Inner {
        runtime: Runtime,
        adapter: Adapter,
        /// The scan's event stream while scanning.
        scan: Mutex<Option<Events>>,
        selected: Mutex<Option<Peripheral>>,
        link: Mutex<Option<Link>>,
        /// The link's events, apart from [link] so that waiting for one does not hold up writes.
        events: Mutex<Option<mpsc::UnboundedReceiver<BleEvent>>>,
    }

    fn map(error: btleplug::Error) -> ZkError {
        match error {
            btleplug::Error::PermissionDenied => ZkError::Unsupported { reason: "permission".into() },
            btleplug::Error::NoAdapterAvailable => ZkError::Unsupported { reason: "no_adapter".into() },
            btleplug::Error::TimedOut(_) => ZkError::ResourceExhausted { reason: "timeout".into() },
            other => failed(other),
        }
    }

    fn timeout() -> ZkError {
        ZkError::ResourceExhausted { reason: "timeout".into() }
    }

    fn uuid(value: &str) -> Result<Uuid, ZkError> {
        Uuid::from_str(value).map_err(|_| failed("invalid UUID"))
    }

    fn millis(ms: u32) -> Duration {
        Duration::from_millis(u64::from(ms))
    }

    impl Inner {
        pub fn open() -> Result<Self, ZkError> {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("diw-ble")
                .enable_all()
                .build()
                .map_err(failed)?;
            let adapter = runtime.block_on(async {
                let manager = Manager::new().await.map_err(map)?;
                let adapters = manager.adapters().await.map_err(map)?;
                adapters.into_iter().next().ok_or(ZkError::Unsupported { reason: "no_adapter".into() })
            })?;
            Ok(Self { runtime, adapter, scan: Mutex::new(None), selected: Mutex::new(None), link: Mutex::new(None), events: Mutex::new(None) })
        }

        pub fn state(&self) -> BleAdapterState {
            match self.runtime.block_on(async { tokio::time::timeout(Duration::from_secs(3), self.adapter.adapter_state()).await }) {
                Ok(Ok(CentralState::PoweredOn)) => BleAdapterState::PoweredOn,
                Ok(Ok(CentralState::PoweredOff)) => BleAdapterState::PoweredOff,
                _ => BleAdapterState::Unknown,
            }
        }

        async fn advertises(&self, id: &PeripheralId, service: Uuid) -> Option<Peripheral> {
            let peripheral = self.adapter.peripheral(id).await.ok()?;
            let properties = peripheral.properties().await.ok()??;
            (properties.services.contains(&service) || properties.service_data.contains_key(&service)).then_some(peripheral)
        }

        pub fn scan(&self, service: &str, timeout_ms: u32) -> Result<bool, ZkError> {
            let service = uuid(service)?;
            let mut scan = self.scan.lock().unwrap();
            self.runtime.block_on(async {
                if scan.is_none() {
                    let events = self.adapter.events().await.map_err(map)?;
                    self.adapter.start_scan(ScanFilter { services: vec![service] }).await.map_err(map)?;
                    *scan = Some(events);
                    // A peripheral seen by an earlier scan of the stack may not be announced again.
                    for p in self.adapter.peripherals().await.map_err(map)? {
                        if self.advertises(&p.id(), service).await.is_some() {
                            *self.selected.lock().unwrap() = Some(p);
                            return Ok(true);
                        }
                    }
                }
                let events = scan.as_mut().expect("scan started");
                let deadline = tokio::time::Instant::now() + millis(timeout_ms);
                loop {
                    let event = match tokio::time::timeout_at(deadline, events.next()).await {
                        Err(_) => return Ok(false),
                        Ok(None) => return Err(failed("scan ended")),
                        Ok(Some(e)) => e,
                    };
                    let id = match event {
                        CentralEvent::DeviceDiscovered(id) | CentralEvent::DeviceUpdated(id) => id,
                        CentralEvent::ServicesAdvertisement { id, services } if services.contains(&service) => id,
                        CentralEvent::ServiceDataAdvertisement { id, service_data } if service_data.contains_key(&service) => id,
                        _ => continue,
                    };
                    if let Some(p) = self.advertises(&id, service).await {
                        *self.selected.lock().unwrap() = Some(p);
                        return Ok(true);
                    }
                }
            })
        }

        pub fn stop_scan(&self) {
            let mut scan = self.scan.lock().unwrap();
            if scan.take().is_some() {
                let _ = self.runtime.block_on(async { tokio::time::timeout(Duration::from_secs(3), self.adapter.stop_scan()).await });
            }
        }

        pub fn connect(&self, timeout_ms: u32) -> Result<(), ZkError> {
            let peripheral = self.selected.lock().unwrap().clone().ok_or_else(|| failed("no peripheral selected"))?;
            self.disconnect();
            let link = self.runtime.block_on(async {
                tokio::time::timeout(millis(timeout_ms), peripheral.connect()).await.map_err(|_| timeout())?.map_err(map)?;
                let (sender, events) = mpsc::unbounded_channel();
                let mut notifications = peripheral.notifications().await.map_err(map)?;
                let mut central = self.adapter.events().await.map_err(map)?;
                let notify = sender.clone();
                let forward = tokio::spawn(async move {
                    while let Some(n) = notifications.next().await {
                        if notify.send(BleEvent::Notification { characteristic: n.uuid.to_string(), value: n.value }).is_err() {
                            break;
                        }
                    }
                });
                let id = peripheral.id();
                let watch = tokio::spawn(async move {
                    while let Some(e) = central.next().await {
                        if matches!(e, CentralEvent::DeviceDisconnected(ref d) if *d == id) {
                            let _ = sender.send(BleEvent::Disconnected);
                            break;
                        }
                    }
                });
                Ok::<_, ZkError>((Link { peripheral: peripheral.clone(), tasks: vec![forward, watch] }, events))
            })?;
            *self.events.lock().unwrap() = Some(link.1);
            *self.link.lock().unwrap() = Some(link.0);
            Ok(())
        }

        fn peripheral(&self) -> Result<Peripheral, ZkError> {
            self.link.lock().unwrap().as_ref().map(|l| l.peripheral.clone()).ok_or_else(|| failed("not connected"))
        }

        pub fn is_connected(&self) -> bool {
            let Ok(p) = self.peripheral() else { return false };
            self.runtime.block_on(async { p.is_connected().await.unwrap_or(false) })
        }

        pub fn discover(&self, timeout_ms: u32) -> Result<Vec<BleCharacteristicInfo>, ZkError> {
            let p = self.peripheral()?;
            self.runtime.block_on(async {
                tokio::time::timeout(millis(timeout_ms), p.discover_services()).await.map_err(|_| timeout())?.map_err(map)?;
                Ok(p.characteristics()
                    .into_iter()
                    .map(|c| BleCharacteristicInfo { service: c.service_uuid.to_string(), uuid: c.uuid.to_string(), properties: c.properties.bits() })
                    .collect())
            })
        }

        pub fn mtu(&self) -> u16 {
            self.peripheral().map(|p| p.mtu()).unwrap_or(23).max(23)
        }

        fn characteristic(p: &Peripheral, service: &str, characteristic: &str) -> Result<Characteristic, ZkError> {
            let (s, c) = (uuid(service)?, uuid(characteristic)?);
            p.characteristics()
                .into_iter()
                .find(|x| x.service_uuid == s && x.uuid == c)
                .ok_or_else(|| failed("no such characteristic"))
        }

        pub fn read(&self, service: &str, characteristic: &str, timeout_ms: u32) -> Result<Vec<u8>, ZkError> {
            let p = self.peripheral()?;
            let c = Self::characteristic(&p, service, characteristic)?;
            self.runtime.block_on(async { tokio::time::timeout(millis(timeout_ms), p.read(&c)).await.map_err(|_| timeout())?.map_err(map) })
        }

        pub fn write(&self, service: &str, characteristic: &str, value: Vec<u8>, with_response: bool, timeout_ms: u32) -> Result<(), ZkError> {
            let p = self.peripheral()?;
            let c = Self::characteristic(&p, service, characteristic)?;
            let kind = if with_response { WriteType::WithResponse } else { WriteType::WithoutResponse };
            self.runtime.block_on(async {
                tokio::time::timeout(millis(timeout_ms), p.write(&c, &value, kind)).await.map_err(|_| timeout())?.map_err(map)
            })
        }

        pub fn subscribe(&self, service: &str, characteristic: &str, timeout_ms: u32) -> Result<(), ZkError> {
            let p = self.peripheral()?;
            let c = Self::characteristic(&p, service, characteristic)?;
            self.runtime.block_on(async { tokio::time::timeout(millis(timeout_ms), p.subscribe(&c)).await.map_err(|_| timeout())?.map_err(map) })
        }

        pub fn next_event(&self, timeout_ms: u32) -> Option<BleEvent> {
            let mut events = self.events.lock().unwrap();
            let events = events.as_mut()?;
            self.runtime.block_on(async {
                match tokio::time::timeout(millis(timeout_ms), events.recv()).await {
                    Ok(Some(e)) => Some(e),
                    // Both forwarding tasks ended: the link is gone.
                    Ok(None) => Some(BleEvent::Disconnected),
                    Err(_) => None,
                }
            })
        }

        pub fn disconnect(&self) {
            if let Some(link) = self.link.lock().unwrap().take() {
                let p = link.peripheral.clone();
                drop(link);
                let _ = self.runtime.block_on(async { tokio::time::timeout(Duration::from_secs(3), p.disconnect()).await });
            }
        }
    }

    impl Drop for Inner {
        fn drop(&mut self) {
            self.disconnect();
            self.stop_scan();
        }
    }
}

/// Phones use their own platform Bluetooth stacks; this library has none for them.
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
mod imp {
    use super::{BleAdapterState, BleCharacteristicInfo, BleEvent};
    use crate::ZkError;
    use std::convert::Infallible;

    pub struct Inner(Infallible);

    impl Inner {
        pub fn open() -> Result<Self, ZkError> {
            Err(ZkError::Unsupported { reason: "platform".into() })
        }
        pub fn state(&self) -> BleAdapterState {
            match self.0 {}
        }
        pub fn scan(&self, _: &str, _: u32) -> Result<bool, ZkError> {
            match self.0 {}
        }
        pub fn stop_scan(&self) {
            match self.0 {}
        }
        pub fn connect(&self, _: u32) -> Result<(), ZkError> {
            match self.0 {}
        }
        pub fn is_connected(&self) -> bool {
            match self.0 {}
        }
        pub fn discover(&self, _: u32) -> Result<Vec<BleCharacteristicInfo>, ZkError> {
            match self.0 {}
        }
        pub fn mtu(&self) -> u16 {
            match self.0 {}
        }
        pub fn read(&self, _: &str, _: &str, _: u32) -> Result<Vec<u8>, ZkError> {
            match self.0 {}
        }
        pub fn write(&self, _: &str, _: &str, _: Vec<u8>, _: bool, _: u32) -> Result<(), ZkError> {
            match self.0 {}
        }
        pub fn subscribe(&self, _: &str, _: &str, _: u32) -> Result<(), ZkError> {
            match self.0 {}
        }
        pub fn next_event(&self, _: u32) -> Option<BleEvent> {
            match self.0 {}
        }
        pub fn disconnect(&self) {
            match self.0 {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without Bluetooth (a build machine, a computer without an adapter or D-Bus) opening fails with a reason
    /// instead of hanging or panicking.
    #[test]
    fn open_reports_a_reason_without_bluetooth() {
        let started = std::time::Instant::now();
        match ble_central_open() {
            Ok(central) => {
                let _ = central.state();
            }
            Err(ZkError::Unsupported { reason }) => assert!(["no_adapter", "permission", "platform"].contains(&reason.as_str()), "{reason}"),
            Err(ZkError::InvalidInput { reason }) => assert!(reason.starts_with("ble: "), "{reason}"),
            Err(other) => panic!("unexpected {other:?}"),
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
    }
}
