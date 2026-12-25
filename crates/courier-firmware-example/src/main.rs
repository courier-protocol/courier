//! Example firmware for a Courier device.
//!
//! The example compiles and links for `thumbv7em-none-eabihf`. It has no driver for a radio, a
//! flash memory or a random number generator, because these parts depend on the board. The
//! placeholders in `board` stop the firmware when it uses them. A placeholder that returned
//! fixed random numbers would make all keys predictable.
//!
//! Build: `scripts/check-embedded.sh`. A build for the host only prints a note.
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![forbid(unsafe_code)]

#[cfg(target_os = "none")]
mod board;
#[cfg(target_os = "none")]
mod firmware;

#[cfg(not(target_os = "none"))]
fn main() {
    println!("This example is a firmware. Build it with scripts/check-embedded.sh.");
}
