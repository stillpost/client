//! The peripheral role on macOS: serving the three GATT characteristics with
//! CoreBluetooth (BLE draft, "Connection"). The central role is in
//! [`crate::ble_os`]; the byte behaviour is in [`crate::ble_gatt`], which this
//! binding drives.
//!
//! The hint rides as a second service UUID (pinned for -01: CoreBluetooth
//! cannot advertise service data), and the ack characteristic is writable as
//! well as notifying (also pinned: -00 leaves a central no way to acknowledge).
//!
//! The delegate runs on a dispatch queue of its own: the terminal's main
//! thread runs the TUI loop, not a run loop, so callbacks on the main queue
//! would never fire. The delegate's state is found through a registry keyed by
//! the manager's address, because objc2 ivars must be FFI-safe types (an
//! `Arc` is not one) and a single registry is simpler than a pointer cookie.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::{NSObject, ProtocolObject};
use objc2::{AllocAnyThread, define_class, msg_send};
use objc2_core_bluetooth::{
    CBATTError, CBATTRequest, CBAdvertisementDataServiceUUIDsKey, CBAttributePermissions,
    CBCharacteristicProperties, CBManagerState, CBMutableCharacteristic, CBMutableService,
    CBPeripheralManager, CBPeripheralManagerDelegate, CBUUID,
};
use objc2_foundation::{NSArray, NSData, NSDictionary, NSObjectProtocol, NSString};

use crate::ble::BleRadio;
use crate::ble_gatt::GattServer;
use crate::client::{Error, PeerDevice, Result};

/// The service and characteristics (BLE draft, Appendix A).
pub const SERVICE: &str = "93a07ee6-9293-4150-9efd-0728585ad579";
pub const DEPOSIT: &str = "1b158310-03e9-47d6-91db-f05e1c19ec06";
pub const FETCH: &str = "0c51c5b4-91c1-4e1f-93be-a708816a3c2a";
pub const ACK: &str = "cec85617-c00f-4b5d-9acb-13413c78cccf";

/// What the delegate and the owner share.
pub struct Shared {
    pub server: Mutex<GattServer>,
    /// Whole envelopes the peer wrote on deposit.
    pub received: Mutex<Vec<Vec<u8>>>,
    /// The peer's acks, as (status, digest).
    pub acks: Mutex<Vec<(u8, [u8; 32])>>,
    /// Set once the manager is powered on and advertising.
    pub advertising: AtomicBool,
    pub fetch: Mutex<Option<Retained<CBMutableCharacteristic>>>,
    pub ack: Mutex<Option<Retained<CBMutableCharacteristic>>>,
    /// The rotating hint advertised in the second service UUID.
    pub hint: [u8; 8],
}

// SAFETY: CoreBluetooth objects may be used from several threads (the API
// serialises internally; the dispatch queue only decides where callbacks
// run), though the Rust bindings do not mark them Send or Sync.
unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Shared {
    fn new(hint: [u8; 8]) -> Self {
        Shared {
            hint,
            server: Mutex::new(GattServer::default()),
            received: Mutex::new(Vec::new()),
            acks: Mutex::new(Vec::new()),
            advertising: AtomicBool::new(false),
            fetch: Mutex::new(None),
            ack: Mutex::new(None),
        }
    }
}

fn registry() -> &'static Mutex<HashMap<usize, Arc<Shared>>> {
    static R: OnceLock<Mutex<HashMap<usize, Arc<Shared>>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

fn id_of(manager: &CBPeripheralManager) -> usize {
    manager as *const CBPeripheralManager as usize
}

fn shared_of(manager: &CBPeripheralManager) -> Option<Arc<Shared>> {
    registry().lock().ok()?.get(&id_of(manager)).cloned()
}

define_class!(
    // SAFETY: the superclass is NSObject, the ivars are one usize (unused:
    // the state is in the registry), and the protocol is CoreBluetooth's.
    #[unsafe(super(NSObject))]
    #[name = "StillpostBlePeripheral"]
    #[ivars = [usize; 1]]
    struct Delegate;

    impl Delegate {}

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl CBPeripheralManagerDelegate for Delegate {
        #[unsafe(method(peripheralManagerDidUpdateState:))]
        fn did_update_state(&self, manager: &CBPeripheralManager) {
            if unsafe { manager.state() } != CBManagerState::PoweredOn {
                return;
            }
            if let Some(shared) = shared_of(manager) {
                unsafe { serve(manager, &shared) };
            }
        }

        #[unsafe(method(peripheralManager:didReceiveWriteRequests:))]
        fn did_receive_writes(&self, manager: &CBPeripheralManager, requests: &NSArray<CBATTRequest>) {
            let Some(shared) = shared_of(manager) else {
                return;
            };
            for req in requests.iter() {
                let characteristic = unsafe { req.characteristic() };
                let value: Vec<u8> = unsafe { req.value() }
                    .map(|d| d.to_vec())
                    .unwrap_or_default();
                unsafe { manager.respondToRequest_withResult(&req, CBATTError::Success) };
                let uuid = unsafe { characteristic.UUID() };
                let name = unsafe { uuid.UUIDString() }.to_string().to_ascii_lowercase();
                let mut server = shared.server.lock().unwrap();
                if name == DEPOSIT {
                    if let Some(whole) = server.deposit_write(&value) {
                        shared.received.lock().unwrap().push(whole);
                    }
                } else if name == ACK {
                    if let Some(ack) = server.ack_write(&value) {
                        shared.acks.lock().unwrap().push(ack);
                    }
                }
            }
        }

        #[unsafe(method(peripheralManager:didReceiveReadRequest:))]
        fn did_receive_read(&self, manager: &CBPeripheralManager, request: &CBATTRequest) {
            // These characteristics carry writes and notifications only.
            unsafe {
                manager.respondToRequest_withResult(&request, CBATTError::RequestNotSupported)
            };
        }
    }
);

impl Delegate {
    fn new() -> Retained<Self> {
        let this = Self::alloc().set_ivars([0usize; 1]);
        unsafe { msg_send![super(this), init] }
    }
}

/// Publishes the service and starts advertising, once the manager is on.
unsafe fn serve(manager: &CBPeripheralManager, shared: &Shared) {
    let cbuuid = |s: &str| unsafe { CBUUID::UUIDWithString(&NSString::from_str(s)) };
    let deposit = unsafe {
        CBMutableCharacteristic::initWithType_properties_value_permissions(
            CBMutableCharacteristic::alloc(),
            &cbuuid(DEPOSIT),
            CBCharacteristicProperties::Write | CBCharacteristicProperties::WriteWithoutResponse,
            None,
            CBAttributePermissions::Writeable,
        )
    };
    let fetch = unsafe {
        CBMutableCharacteristic::initWithType_properties_value_permissions(
            CBMutableCharacteristic::alloc(),
            &cbuuid(FETCH),
            CBCharacteristicProperties::Notify,
            None,
            CBAttributePermissions::empty(),
        )
    };
    let ack = unsafe {
        CBMutableCharacteristic::initWithType_properties_value_permissions(
            CBMutableCharacteristic::alloc(),
            &cbuuid(ACK),
            CBCharacteristicProperties::Notify | CBCharacteristicProperties::Write,
            None,
            CBAttributePermissions::Writeable,
        )
    };
    *shared.fetch.lock().unwrap() = Some(fetch.clone());
    *shared.ack.lock().unwrap() = Some(ack.clone());
    let service = unsafe {
        CBMutableService::initWithType_primary(CBMutableService::alloc(), &cbuuid(SERVICE), true)
    };
    let characteristics = NSArray::from_retained_slice(&[
        deposit.clone().into_super(),
        fetch.clone().into_super(),
        ack.clone().into_super(),
    ]);
    unsafe { service.setCharacteristics(Some(&characteristics)) };
    unsafe { manager.addService(&service) };
    // The service UUID plus the hint UUID (pin 32).
    let hint_uuid = cb_hint_uuid(&shared.hint);
    let uuids = NSArray::from_retained_slice(&[cbuuid(SERVICE), hint_uuid]);
    let key = unsafe { CBAdvertisementDataServiceUUIDsKey };
    let value: Retained<objc2::runtime::AnyObject> = uuids.into_super().into_super();
    let advert = NSDictionary::from_retained_objects(&[key], &[value]);
    unsafe { manager.startAdvertising(Some(&advert)) };
    shared.advertising.store(true, Ordering::Relaxed);
}

fn cb_hint_uuid(hint: &[u8; 8]) -> Retained<CBUUID> {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&crate::ble::HINT_PREFIX);
    b[8..].copy_from_slice(hint);
    let data = NSData::with_bytes(&b);
    unsafe { CBUUID::UUIDWithData(&data) }
}

/// The peripheral role as a [`BleRadio`].
pub struct Peripheral {
    shared: Arc<Shared>,
    /// Kept alive: the manager holds its delegate weakly.
    _delegate: Retained<Delegate>,
    manager: Retained<CBPeripheralManager>,
}

impl Peripheral {
    /// Starts serving, advertising `hint`.
    pub fn start(hint: [u8; 8]) -> Result<Self> {
        let shared = Arc::new(Shared::new(hint));
        let delegate = Delegate::new();
        let queue = DispatchQueue::new("dev.stillpost.ble", None);
        let manager = unsafe {
            CBPeripheralManager::initWithDelegate_queue(
                CBPeripheralManager::alloc(),
                Some(&ProtocolObject::from_ref(&*delegate)),
                Some(&queue),
            )
        };
        registry()
            .lock()
            .map_err(|_| Error::Transport("BLE registry".into()))?
            .insert(id_of(&manager), shared.clone());
        Ok(Peripheral {
            shared,
            _delegate: delegate,
            manager,
        })
    }

    /// Sends the queued fetch and ack notifications, if the peer subscribed.
    pub fn notify(&self) {
        let Some(fetch) = self.shared.fetch.lock().unwrap().clone() else {
            return;
        };
        loop {
            let next = self.shared.server.lock().unwrap().fetch_notification();
            let Some(chunk) = next else { break };
            let data = NSData::with_bytes(&chunk);
            unsafe {
                self.manager
                    .updateValue_forCharacteristic_onSubscribedCentrals(&data, &fetch, None);
            }
        }
        let Some(ack) = self.shared.ack.lock().unwrap().clone() else {
            return;
        };
        loop {
            let next = self.shared.server.lock().unwrap().ack_notification();
            let Some(bytes) = next else { break };
            let data = NSData::with_bytes(&bytes);
            unsafe {
                self.manager
                    .updateValue_forCharacteristic_onSubscribedCentrals(&data, &ack, None);
            }
        }
    }
}

impl Drop for Peripheral {
    fn drop(&mut self) {
        unsafe { self.manager.stopAdvertising() };
        if let Ok(mut r) = registry().lock() {
            r.remove(&id_of(&self.manager));
        }
    }
}

impl BleRadio for Peripheral {
    fn present(&mut self, _peer: &PeerDevice) -> bool {
        self.shared.advertising.load(Ordering::Relaxed)
    }

    fn deposit(&mut self, _peer: &PeerDevice, chunks: &[Vec<u8>]) -> Result<()> {
        let whole: Vec<u8> = chunks.concat();
        self.shared.server.lock().unwrap().queue_fetch(&whole);
        self.notify();
        Ok(())
    }

    fn fetch(&mut self, _peer: &PeerDevice) -> Result<Vec<Vec<u8>>> {
        Ok(std::mem::take(&mut *self.shared.received.lock().unwrap()))
    }

    fn acknowledge(&mut self, _peer: &PeerDevice, status: u8, digest: &[u8; 32]) -> Result<()> {
        self.shared.server.lock().unwrap().queue_ack(status, digest);
        self.notify();
        Ok(())
    }

    fn acks(&mut self, _peer: &PeerDevice) -> Result<Vec<Vec<u8>>> {
        Ok(self
            .shared
            .acks
            .lock()
            .unwrap()
            .drain(..)
            .map(|(st, d)| {
                let mut v = vec![st];
                v.extend_from_slice(&d);
                v
            })
            .collect())
    }

    fn hints(&mut self) -> Vec<[u8; 8]> {
        Vec::new()
    }
}
