//! C interface of the Courier device stack.
//!
//! A Zephyr application written in C links this crate as a static library. The Zephyr module
//! in `zephyr/` of this repository builds the library, implements the port functions and offers
//! the public API `courier/courier.h`. `docs/zephyr.md` describes the design.
//!
//! Layers:
//!
//! ```text
//! application (C)            courier/courier.h
//! zephyr/src/*.c             thread, event queue, Bluetooth host, NVS, CSPRNG, shell
//! ------------------------   zephyr/include/courier/courier_rs.h  (this crate)
//! api, instance, app, port   exported functions `courier_rs_*`, imported `courier_port_*`
//! courier-device             state machine, no I/O
//! ```
//!
//! Rules of this crate:
//!
//! - No heap, no thread, no clock. The caller passes the time with every call.
//! - One instance. Every exported function takes a guard. A second call that arrives while a
//!   call runs gets [`api::E_BUSY`] and has no effect. This covers a call from a callback and a
//!   call from another thread.
//! - Pointers from C are checked for null and turned into slices at the boundary. Lengths are
//!   checked against the limits before any use.
//! - A panic ends in `courier_port_fatal`, which resets the device (feature `panic-handler`).
//! - The crate writes no cryptographic primitive and keeps no key in its own state.
//!
//! This is the only crate of the project that contains `unsafe` code. The modules [`port`],
//! `instance` and [`api`] allow it. All other modules are checked with `deny(unsafe_code)`.
//!
//! Experimental. Not reviewed. Sections 5.4, 8.3 and 8.4 of the specification define security
//! mechanisms without cryptographic review.
#![cfg_attr(not(test), no_std)]

mod abi;
pub mod api;
mod app;
#[cfg(feature = "fw-update")]
mod image;
mod instance;
pub mod port;

#[cfg(all(feature = "panic-handler", not(test)))]
mod panic {
    /// A panic in the firmware ends in a reset. The handler prints nothing: formatting code
    /// would add size, and the message could contain data of a peer.
    #[panic_handler]
    fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
        crate::port::fatal(crate::port::FATAL_PANIC)
    }
}

#[cfg(test)]
mod tests;
