//! Courier simulator.
//!
//! The simulator connects the state machines of `courier-device`, `courier-gateway` and
//! `courier-server` with simulated time, an in-memory BLE link and an in-memory transport. It
//! runs the same protocol code as the real adapters. Tests never sleep: [`SimClock`] advances
//! to the next deadline.
//!
//! The random number generator of the simulator is deterministic. It MUST NOT be used outside
//! tests and simulations.
//!
//! | Module | Content |
//! |--------|---------|
//! | `world` | [`World`]: links, contacts, network, time, attacks, checks |
//! | `apps` | Applications of devices and servers that record results |
//! | `sweep` | Random worlds with failures, for many seeds |
//! | `wire` | Observer: a key and nonce protects one message only |
//! | `firmware` | Signed test images. No SUIT |
#![forbid(unsafe_code)]

pub mod apps;
pub mod firmware;
pub mod sweep;
pub mod wire;
pub mod world;

pub use apps::Outcome;
pub use world::{BleLink, Got, Host, NetLink, World};

use courier_core::io::{Area, Clock, Storage, StorageKey};
use courier_core::time::{Duration, Instant};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

/// Shared simulated clock.
#[derive(Clone, Debug, Default)]
pub struct SimClock(Rc<Cell<u64>>);

impl SimClock {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn advance(&self, d: Duration) {
        self.0.set(self.0.get().saturating_add(d.as_millis()));
    }
    /// Moves the clock forward to `t`. The clock never moves backward.
    pub fn advance_to(&self, t: Instant) {
        self.0.set(self.0.get().max(t.as_millis()));
    }
}

impl Clock for SimClock {
    fn now(&self) -> Instant {
        Instant::from_millis(self.0.get())
    }
}

/// Deterministic generator for simulations, seeded per party.
pub type SimRng = rand_chacha::ChaCha20Rng;

/// Creates the generator of one simulated party.
pub fn rng(seed: u64) -> SimRng {
    use rand_core::SeedableRng;
    SimRng::seed_from_u64(seed)
}

/// Persistent storage in memory. It survives a simulated reboot of its device. `fail_writes`
/// makes every `store` fail, to test the reservation rules of Sections 3.3 and 8.4.
#[derive(Clone, Debug, Default)]
pub struct MemStorage {
    records: BTreeMap<(u8, u32), Vec<u8>>,
    pub fail_writes: bool,
    pub writes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemStorageError {
    /// The buffer of the caller is too small for the record.
    Buffer,
    /// Injected write failure.
    Write,
}

impl MemStorage {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    /// Number of records of one area.
    pub fn count(&self, area: Area) -> usize {
        self.records
            .keys()
            .filter(|(a, _)| *a == area as u8)
            .count()
    }
}

impl Storage for MemStorage {
    type Error = MemStorageError;

    fn load(&mut self, key: StorageKey, buf: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        match self.records.get(&(key.area as u8, key.id)) {
            None => Ok(None),
            Some(v) => {
                buf.get_mut(..v.len())
                    .ok_or(MemStorageError::Buffer)?
                    .copy_from_slice(v);
                Ok(Some(v.len()))
            }
        }
    }

    fn store(&mut self, key: StorageKey, value: &[u8]) -> Result<(), Self::Error> {
        if self.fail_writes {
            return Err(MemStorageError::Write);
        }
        self.writes += 1;
        self.records
            .insert((key.area as u8, key.id), value.to_vec());
        Ok(())
    }

    fn remove(&mut self, key: StorageKey) -> Result<(), Self::Error> {
        if self.fail_writes {
            return Err(MemStorageError::Write);
        }
        self.records.remove(&(key.area as u8, key.id));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_is_monotonic_and_shared() {
        let clock = SimClock::new();
        let other = clock.clone();
        clock.advance(Duration::from_secs(5));
        assert_eq!(other.now(), Instant::from_millis(5000));
        other.advance_to(Instant::from_millis(1000));
        assert_eq!(clock.now(), Instant::from_millis(5000));
        other.advance_to(Instant::from_millis(9000));
        assert_eq!(clock.now(), Instant::from_millis(9000));
    }

    #[test]
    fn storage_round_trip_and_failures() {
        let mut s = MemStorage::new();
        let key = StorageKey {
            area: Area::Context,
            id: 1,
        };
        let mut buf = [0u8; 8];
        assert_eq!(s.load(key, &mut buf), Ok(None));
        s.store(key, &[1, 2, 3]).unwrap();
        assert_eq!(s.load(key, &mut buf), Ok(Some(3)));
        assert_eq!(buf[..3], [1, 2, 3]);
        assert_eq!(s.load(key, &mut [0u8; 2]), Err(MemStorageError::Buffer));
        s.fail_writes = true;
        assert_eq!(s.store(key, &[9]), Err(MemStorageError::Write));
        assert_eq!(s.load(key, &mut buf), Ok(Some(3)));
        s.fail_writes = false;
        s.remove(key).unwrap();
        assert_eq!(s.count(Area::Context), 0);
    }

    #[test]
    fn rng_is_reproducible() {
        use rand_core::RngCore;
        assert_eq!(rng(7).next_u64(), rng(7).next_u64());
        assert_ne!(rng(7).next_u64(), rng(8).next_u64());
    }
}
