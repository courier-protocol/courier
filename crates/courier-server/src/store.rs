//! Durable storage of the server.
//!
//! The server keeps its working state in memory and writes every change through [`Store`]. The
//! store holds opaque records under a [`Key`], so a database needs one table with a key and a
//! value. The values contain context sets and handshake secrets. An implementation protects them
//! like private keys (Section 8.8).

use std::collections::{BTreeMap, HashMap};
use zeroize::Zeroizing;

/// Key of one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Key {
    /// Credential, EID evidence and settings of a device, by `kid_I`.
    Device([u8; 8]),
    /// Context sets of a device (Section 8.4).
    Contexts([u8; 8]),
    /// A processed uplink with its response (Section 5.4).
    Uplink {
        device: [u8; 8],
        set: u32,
        index: u32,
    },
    /// A handshake session (Section 8.3).
    Session(SessionKey),
    /// A response whose context set was deleted, by `req-hash`.
    Retained([u8; 32]),
    /// A downlink request, by its handle.
    Request(u64),
}

/// Identifier of a handshake session (Section 8.3).
///
/// SPEC-GAP: Section 8.3 keeps a session "under SHA-256(`message_1`)". This value alone does
/// not identify a session. A key update of a device and an
/// unprotected handshake with the same `message_1` are two sessions, and so are key updates of
/// two devices. Otherwise a registered device could send a copied `message_1` as its own key
/// update and take the session of the device that created the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionKey {
    /// `kid_I` of the device for a key update, `None` for an unprotected handshake.
    pub device: Option<[u8; 8]>,
    /// SHA-256(`message_1`).
    pub message_1: [u8; 32],
}

/// Bytes of a record. They are erased when dropped.
pub type Value = Zeroizing<Vec<u8>>;

/// One step of a transaction.
#[derive(Clone)]
pub enum Op {
    /// The transaction fails with [`StoreError::Conflict`] if the record differs from `value` at
    /// this point of the transaction. `None` means that the record does not exist.
    Expect {
        key: Key,
        value: Option<Value>,
    },
    Put {
        key: Key,
        value: Value,
    },
    /// Deletes a record. A missing record is no error.
    Delete {
        key: Key,
    },
}

impl std::fmt::Debug for Op {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No values: they contain keys.
        match self {
            Op::Expect { key, .. } => write!(f, "Expect({key:?})"),
            Op::Put { key, .. } => write!(f, "Put({key:?})"),
            Op::Delete { key } => write!(f, "Delete({key:?})"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// An [`Op::Expect`] failed: another server instance changed the record.
    #[error("another instance changed a record")]
    Conflict,
    #[error("storage failure: {0}")]
    Failed(String),
}

/// Transactional storage.
///
/// [`Self::transact`] is the same with steps that a function creates inside the open
/// transaction. The application can write through [`Self::Tx`] in the same transaction.
///
/// `commit` applies all steps in their order or none of them, isolated from other instances, and
/// returns `Ok` only after the result is durable. Isolated means: between an [`Op::Expect`] and
/// the end of the transaction no other instance changes this record. A comparison at the level
/// "read committed" is not enough. The store locks the row, also for a record that does not exist,
/// or uses the level "serializable". The index and duplicate rules of Sections 5.4
/// and 8.4 depend on this. If `commit` reports a failure although the transaction took effect,
/// the next `Expect` finds the difference and the server loads its state again.
///
/// The records MUST be the newest state. For a restored backup use
/// [`Server::open_backup`](crate::Server::open_backup). [`Server::open`](crate::Server::open) on an
/// old backup uses nonces a second time, and nothing detects it.
pub trait Store {
    /// Handle through which the application writes inside an open transaction.
    type Tx: ?Sized;
    fn load(&mut self) -> Result<Vec<(Key, Value)>, StoreError>;
    fn commit(&mut self, ops: &[Op]) -> Result<(), StoreError>;
    /// False if another instance may have changed a record since the last [`Self::load`] of this
    /// one. The server then loads its state again.
    ///
    /// The server asks at most once per sync, before it answers an uplink with an unknown context
    /// with an unprotected 4.01. After a recovery this answer ends an uplink of the device. An
    /// instance with an old state MUST NOT give it (Section 8.5). So the function reads a value
    /// that every other writer changes, for example an epoch or a counter. If the store cannot
    /// know this, only one instance may run, or
    /// [`Config::unknown_context_hint`](crate::Config::unknown_context_hint) is false.
    fn is_current(&mut self) -> Result<bool, StoreError>;
    /// Opens a transaction, calls `body` once, applies the returned steps as [`Self::commit`]
    /// does, and makes all of it durable.
    ///
    /// `Ok` means that the writes of `body` and all steps are durable. `Err` means that none of
    /// them took effect, or that the effect is not known. It never means that a part took effect.
    /// If `body` returns an error, nothing takes effect, and the function returns this error. If
    /// `body` panics, nothing takes effect either: the store rolls back while the panic unwinds.
    ///
    /// The store needs a time limit for the transaction, because the server waits for it.
    fn transact<T>(&mut self, body: &mut Body<'_, Self::Tx, T>) -> Result<T, StoreError>;
}

/// The work inside of [`Store::transact`]: the steps to write and a result for the caller.
pub type Body<'a, Tx, T> = dyn FnMut(&mut Tx) -> Result<(Vec<Op>, T), StoreError> + 'a;

/// Store in memory. It is not durable: after a restart the devices need a recovery
/// (Section 8.5). For tests, simulations and experiments.
#[derive(Clone, Default)]
pub struct MemoryStore {
    records: BTreeMap<Key, Value>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    pub fn get(&self, key: &Key) -> Option<&Value> {
        self.records.get(key)
    }
    pub fn keys(&self) -> impl Iterator<Item = &Key> {
        self.records.keys()
    }
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MemoryStore({} records)", self.records.len())
    }
}

impl Store for MemoryStore {
    type Tx = ();

    /// Nobody else has access to the memory.
    fn is_current(&mut self) -> Result<bool, StoreError> {
        Ok(true)
    }

    fn transact<T>(&mut self, body: &mut Body<'_, (), T>) -> Result<T, StoreError> {
        let (ops, result) = body(&mut ())?;
        self.commit(&ops)?;
        Ok(result)
    }

    fn load(&mut self) -> Result<Vec<(Key, Value)>, StoreError> {
        Ok(self.records.iter().map(|(k, v)| (*k, v.clone())).collect())
    }

    fn commit(&mut self, ops: &[Op]) -> Result<(), StoreError> {
        let mut changed: HashMap<Key, Option<&Value>> = HashMap::new();
        for op in ops {
            match op {
                Op::Expect { key, value } => {
                    let found = changed
                        .get(key)
                        .copied()
                        .unwrap_or_else(|| self.records.get(key));
                    if found != value.as_ref() {
                        return Err(StoreError::Conflict);
                    }
                }
                Op::Put { key, value } => {
                    changed.insert(*key, Some(value));
                }
                Op::Delete { key } => {
                    changed.insert(*key, None);
                }
            }
        }
        for (key, value) in changed {
            match value {
                Some(v) => self.records.insert(key, v.clone()),
                None => self.records.remove(&key),
            };
        }
        Ok(())
    }
}

/// The store plus writes that may wait. A failed write that is not needed before the next step
/// goes to the backlog. Every later transaction contains the backlog first, so the order of the
/// writes never changes.
pub(crate) struct Db<S> {
    pub store: S,
    backlog: Vec<Op>,
    /// The memory differs from the store. The server loads its state again.
    pub stale: bool,
}

/// A transaction failed. The reason is in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DbFailed;

/// Why [`Db::transact`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransactFailed {
    /// Nothing took effect.
    NoEffect,
    /// The store reported an error. The write can have taken effect.
    Unknown,
}

impl<S: Store> Db<S> {
    pub fn new(store: S) -> Self {
        Db {
            store,
            backlog: Vec::new(),
            stale: false,
        }
    }

    /// Writes `ops` or nothing.
    pub fn commit(&mut self, ops: Vec<Op>) -> Result<(), DbFailed> {
        let before = self.backlog.len();
        self.backlog.extend(ops);
        self.flush().inspect_err(|_| self.backlog.truncate(before))
    }

    /// Runs `body` inside a transaction and writes the backlog and the steps of `body`, or nothing.
    /// `None` from `body` takes everything back.
    pub fn transact<T>(
        &mut self,
        body: impl FnOnce(&mut S::Tx) -> Option<(Vec<Op>, T)>,
    ) -> Result<T, TransactFailed> {
        if self.stale {
            return Err(TransactFailed::NoEffect);
        }
        let (backlog, mut body) = (&self.backlog, Some(body));
        let mut refused = false;
        let result = self.store.transact(&mut |tx| {
            let body = body.take();
            let body = body.ok_or_else(|| StoreError::Failed("a second call".into()))?;
            let Some((ops, result)) = body(tx) else {
                refused = true;
                return Err(StoreError::Failed("the application".into()));
            };
            let mut all = backlog.clone();
            all.extend(ops);
            Ok((all, result))
        });
        match result {
            Ok(r) => {
                self.backlog.clear();
                Ok(r)
            }
            Err(e) => {
                log::error!("store: {e}");
                self.stale |= e == StoreError::Conflict;
                Err(if refused || e == StoreError::Conflict {
                    TransactFailed::NoEffect
                } else {
                    TransactFailed::Unknown
                })
            }
        }
    }

    /// Writes `ops` now or, after a failure, with a later transaction. Returns `true` if the
    /// data is durable.
    pub fn queue(&mut self, ops: Vec<Op>) -> bool {
        self.backlog.extend(ops);
        self.flush().is_ok()
    }

    pub fn flush(&mut self) -> Result<(), DbFailed> {
        if self.stale {
            return Err(DbFailed);
        }
        if self.backlog.is_empty() {
            return Ok(());
        }
        match self.store.commit(&self.backlog) {
            Ok(()) => {
                self.backlog.clear();
                Ok(())
            }
            Err(e) => {
                log::error!("store: {e}");
                self.stale |= e == StoreError::Conflict;
                Err(DbFailed)
            }
        }
    }

    /// Asks the store if the memory is the present state. If not, or after an error, the memory
    /// counts as stale.
    pub fn is_current(&mut self) -> bool {
        match self.store.is_current() {
            Ok(true) => return true,
            Ok(false) => log::warn!("another instance changed the store"),
            Err(e) => log::error!("store: {e}"),
        }
        self.stale = true;
        false
    }

    pub fn reload(&mut self) -> Result<Vec<(Key, Value)>, DbFailed> {
        let records = self.store.load().map_err(|e| {
            log::error!("store: {e}");
            DbFailed
        })?;
        self.backlog.clear();
        self.stale = false;
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(b: &[u8]) -> Value {
        Zeroizing::new(b.to_vec())
    }
    const A: Key = Key::Request(1);
    const B: Key = Key::Request(2);

    #[test]
    fn transactions_are_atomic_and_ordered() {
        let mut s = MemoryStore::new();
        s.commit(&[
            Op::Expect {
                key: A,
                value: None,
            },
            Op::Put {
                key: A,
                value: v(b"1"),
            },
        ])
        .unwrap();
        // The second Expect fails, so the first Put has no effect.
        let bad = [
            Op::Put {
                key: B,
                value: v(b"x"),
            },
            Op::Delete { key: A },
            Op::Expect {
                key: A,
                value: Some(v(b"1")),
            },
        ];
        assert_eq!(s.commit(&bad), Err(StoreError::Conflict));
        assert_eq!((s.len(), s.get(&A)), (1, Some(&v(b"1"))));
        // An Expect sees the earlier steps of its transaction.
        s.commit(&[
            Op::Put {
                key: A,
                value: v(b"2"),
            },
            Op::Expect {
                key: A,
                value: Some(v(b"2")),
            },
            Op::Delete { key: A },
            Op::Expect {
                key: A,
                value: None,
            },
        ])
        .unwrap();
        assert!(s.is_empty());
        s.commit(&[Op::Delete { key: B }]).unwrap();
    }

    struct Flaky(MemoryStore, bool);
    impl Store for Flaky {
        type Tx = ();
        fn is_current(&mut self) -> Result<bool, StoreError> {
            Ok(true)
        }
        fn transact<T>(&mut self, body: &mut Body<'_, (), T>) -> Result<T, StoreError> {
            let (ops, result) = body(&mut ())?;
            self.commit(&ops).map(|()| result)
        }
        fn load(&mut self) -> Result<Vec<(Key, Value)>, StoreError> {
            self.0.load()
        }
        fn commit(&mut self, ops: &[Op]) -> Result<(), StoreError> {
            if self.1 {
                return Err(StoreError::Failed("test".into()));
            }
            self.0.commit(ops)
        }
    }

    #[test]
    fn backlog_keeps_order_and_failed_commit_leaves_no_trace() {
        let mut db = Db::new(Flaky(MemoryStore::new(), true));
        assert!(!db.queue(vec![Op::Put {
            key: A,
            value: v(b"old")
        }]));
        assert_eq!(
            db.commit(vec![Op::Put {
                key: B,
                value: v(b"critical")
            }]),
            Err(DbFailed)
        );
        db.store.1 = false;
        db.commit(vec![
            Op::Expect {
                key: A,
                value: Some(v(b"old")),
            },
            Op::Put {
                key: A,
                value: v(b"new"),
            },
        ])
        .unwrap();
        assert_eq!(db.store.0.get(&A), Some(&v(b"new")));
        assert_eq!(db.store.0.get(&B), None);
        // A conflict stops all writes until the state is loaded again.
        assert_eq!(
            db.commit(vec![Op::Expect {
                key: A,
                value: None
            }]),
            Err(DbFailed)
        );
        assert!(db.stale);
        assert_eq!(db.commit(vec![Op::Delete { key: A }]), Err(DbFailed));
        assert_eq!(db.reload().unwrap().len(), 1);
        db.commit(vec![Op::Delete { key: A }]).unwrap();
        assert!(db.store.0.is_empty());
    }

    #[test]
    fn debug_shows_no_values() {
        let op = Op::Put {
            key: A,
            value: v(b"secret"),
        };
        assert_eq!(format!("{op:?}"), "Put(Request(1))");
    }
}
