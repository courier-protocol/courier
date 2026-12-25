//! The one instance of the device stack, in static memory.
#![allow(unsafe_code)]

use crate::port::{PortRng, PortStorage};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};
use courier_device::Device;

pub(crate) struct State {
    pub device: Device<PortStorage, PortRng>,
    /// The state machine received `Event::Boot`.
    pub booted: bool,
}

/// The instance without a value for "not created" inside `State`. The static object is all
/// zero before the start and therefore takes RAM (`.bss`) and no flash (`.data`).
struct Slot {
    created: bool,
    state: MaybeUninit<State>,
}

struct Cell {
    /// True while a call uses `slot`.
    busy: AtomicBool,
    slot: UnsafeCell<Slot>,
}

// SAFETY: `slot` is only reached through `enter`. `enter` admits one caller at a time: it takes
// `busy` with an atomic compare and exchange and refuses every caller that finds it set.
unsafe impl Sync for Cell {}

static CELL: Cell = Cell {
    busy: AtomicBool::new(false),
    slot: UnsafeCell::new(Slot {
        created: false,
        state: MaybeUninit::uninit(),
    }),
};

/// Another call is in progress: from another thread, or from a callback of the running call.
#[derive(Debug)]
pub(crate) struct Busy;

fn enter<T>(f: impl FnOnce(&mut Slot) -> T) -> Result<T, Busy> {
    if CELL
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(Busy);
    }
    // SAFETY: this caller set `busy`, so no other reference to the content exists. The
    // reference ends before `busy` is cleared. A panic in `f` resets the device in the
    // firmware; in a host test the flag stays set and later calls are refused.
    let r = f(unsafe { &mut *CELL.slot.get() });
    CELL.busy.store(false, Ordering::Release);
    Ok(r)
}

/// Runs `f` with exclusive access to the instance, or with `None` before [`create`].
pub(crate) fn with<T>(f: impl FnOnce(Option<&mut State>) -> T) -> Result<T, Busy> {
    enter(|slot| {
        if !slot.created {
            return f(None);
        }
        // SAFETY: `created` is only set by `create`, after it wrote a complete `State`.
        // Nothing drops or replaces the value after that.
        f(Some(unsafe { slot.state.assume_init_mut() }))
    })
}

/// Creates the instance. Returns false if it exists.
pub(crate) fn create(make: impl FnOnce() -> State) -> Result<bool, Busy> {
    enter(|slot| {
        if slot.created {
            return false;
        }
        slot.state.write(make());
        slot.created = true;
        true
    })
}

/// Size of the instance in static memory, in bytes.
pub(crate) const SIZE: usize = core::mem::size_of::<Cell>();
