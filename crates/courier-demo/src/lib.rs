//! Parts of the demo programs. Experimental, not reviewed, not for production: the server keeps
//! its state in memory, and the keys are in files.
#![forbid(unsafe_code)]

pub mod args;
pub mod bridge;
#[cfg(feature = "server")]
pub mod files;
pub mod gateway;
pub mod logger;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub mod virtual_device;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
/// Receives the lines that a program shows.
pub type Log = Box<dyn FnMut(String) + Send>;
