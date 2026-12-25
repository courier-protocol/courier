//! Placeholders for the drivers of a board. Each function stops the firmware. Replace them.

use courier_core::io::{Advertising, BlePeripheral, Storage, StorageKey};
use courier_core::Instant;
use rand_core::{CryptoRng, RngCore};

/// Stops the firmware. The compiler cannot see that no value exists. It therefore keeps the code
/// after a call, and the linked image has a realistic size.
fn missing<T>(driver: &str) -> T {
    core::hint::black_box(None::<T>).expect(driver)
}

/// What the interrupts of the radio report to the main loop.
#[allow(dead_code, reason = "a driver creates the values")]
pub enum Input {
    Connected,
    NotificationsEnabled {
        att_mtu: u16,
    },
    /// One write to the characteristic. The number of bytes in the buffer.
    Frame(usize),
    Disconnected,
    /// The deadline passed.
    Timeout,
}

/// Monotonic time since the boot in milliseconds.
pub fn now() -> Instant {
    missing("timer")
}

/// Sleeps until the radio has an event or until `deadline`.
pub fn wait(_deadline: Option<Instant>, _frame: &mut [u8]) -> Input {
    missing("interrupts")
}

/// GATT server and advertiser of the Bluetooth stack.
pub struct Radio;

impl BlePeripheral for Radio {
    type Error = ();
    fn advertise(&mut self, _sets: &[Advertising]) -> Result<(), ()> {
        missing("radio")
    }
    fn rotate_address(&mut self) -> Result<(), ()> {
        missing("radio")
    }
    fn notify(&mut self, _frame: &[u8]) -> Result<(), ()> {
        missing("radio")
    }
    fn disconnect(&mut self) -> Result<(), ()> {
        missing("radio")
    }
}

/// Non-volatile memory. A write must be durable when the function returns: the reservation of
/// indexes and counters depends on it (Sections 3.3, 8.4).
pub struct Flash;

impl Storage for Flash {
    type Error = ();
    fn load(&mut self, _key: StorageKey, _buf: &mut [u8]) -> Result<Option<usize>, ()> {
        missing("flash")
    }
    fn store(&mut self, _key: StorageKey, _value: &[u8]) -> Result<(), ()> {
        missing("flash")
    }
    fn remove(&mut self, _key: StorageKey) -> Result<(), ()> {
        missing("flash")
    }
}

/// Hardware random number generator, suitable for keys.
pub struct Random;

impl CryptoRng for Random {}
impl RngCore for Random {
    fn next_u32(&mut self) -> u32 {
        missing("random number generator")
    }
    fn next_u64(&mut self) -> u64 {
        missing("random number generator")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        missing("random number generator")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        missing("random number generator")
    }
}
