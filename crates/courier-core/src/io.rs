//! Traits between the protocol logic and its environment.
//!
//! The state machines of `courier-device`, `courier-gateway` and `courier-server` do no I/O.
//! They take events with a time value and return actions. A driver (the simulator or a real
//! adapter) turns actions into calls on these traits and results into events. The same protocol
//! code therefore runs in the simulator and on real transports.
//!
//! Traits that need `std` types (BLE central, gateway to server transport) are defined in
//! `courier-gateway` and `courier-server`.

use crate::time::Instant;

/// Random numbers. The device needs a cryptographically secure generator.
pub use rand_core::{CryptoRng, RngCore};

/// Monotonic clock of a driver. Protocol code never calls it: drivers read it and pass the value
/// with each event.
pub trait Clock {
    fn now(&self) -> Instant;
}

/// Area of the persistent store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Area {
    /// Static key pair, `CRED_I`, claim code hash, claim permission (Section 8.1).
    Identity = 1,
    /// Reserved EID counter (Section 3.3).
    EidCounter = 2,
    /// Home record and state of a binding.
    Binding = 3,
    /// Context sets with reserved indexes and processed records (Section 8.4).
    Context = 4,
    /// Handshake session (Section 8.3).
    Handshake = 5,
    /// Queued uplinks and their state (Section 4.5).
    Uplink = 6,
    /// Stored responses to downlink requests (Section 5.4).
    ResponseCache = 7,
    /// Blob progress (Section 7.4).
    Blob = 8,
    /// Data of the application.
    App = 9,
}

/// Key of one record in the persistent store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StorageKey {
    pub area: Area,
    pub id: u32,
}

/// Persistent key-value storage.
///
/// `store` MUST be durable when it returns: the index and counter reservations of Sections 3.3
/// and 8.4 depend on it. A record is written completely or not at all.
pub trait Storage {
    type Error: core::fmt::Debug;
    /// Reads a record into `buf`. Returns its length, or `None` if the record does not exist.
    fn load(&mut self, key: StorageKey, buf: &mut [u8]) -> Result<Option<usize>, Self::Error>;
    fn store(&mut self, key: StorageKey, value: &[u8]) -> Result<(), Self::Error>;
    fn remove(&mut self, key: StorageKey) -> Result<(), Self::Error>;
}

/// Advertising request of the device state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advertising {
    /// Complete advertising data.
    pub data: [u8; 31],
    pub len: u8,
    /// `ADV_IND` if true, `ADV_NONCONN_IND` if false (Section 4.6).
    pub connectable: bool,
    /// Advertising interval in microseconds.
    pub interval_us: u32,
}

/// BLE peripheral driver of a device: one GATT service with the Courier Transfer
/// characteristic (Section 4.2). The link is unencrypted and unauthenticated.
pub trait BlePeripheral {
    type Error: core::fmt::Debug;
    /// Sets the advertising sets, one per advertised entry. The controller alternates between
    /// them from one advertising event to the next (Section 4.1). An empty slice stops
    /// advertising.
    fn advertise(&mut self, sets: &[Advertising]) -> Result<(), Self::Error>;
    /// Changes the private device address (Section 3.3).
    fn rotate_address(&mut self) -> Result<(), Self::Error>;
    /// Sends one frame as a notification.
    fn notify(&mut self, frame: &[u8]) -> Result<(), Self::Error>;
    fn disconnect(&mut self) -> Result<(), Self::Error>;
}
