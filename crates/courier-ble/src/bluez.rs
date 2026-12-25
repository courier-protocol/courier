//! ATT_MTU from BlueZ before 5.62.
//!
//! These releases have no property `MTU` at a characteristic, and `btleplug` reports the least
//! value, 23. With it a session is slow and has no blob transfer. The method `AcquireWrite`
//! (BlueZ 5.46 and later) returns the value together with a socket. This module closes the
//! socket at once and continues with `WriteValue`.

use crate::transfer_characteristic;
use dbus::arg::{OwnedFd, PropMap};
use dbus::blocking::stdintf::org_freedesktop_dbus::ObjectManager;
use dbus::blocking::Connection;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(2);
const CHARACTERISTIC: &str = "org.bluez.GattCharacteristic1";

/// `device` is the identifier of `btleplug`: `hci0/dev_00_11_22_33_44_55`. Call it after the
/// service discovery and before the first write.
pub async fn att_mtu(device: String) -> Option<u16> {
    let result = tokio::task::spawn_blocking(move || read(&device)).await;
    match result {
        Ok(Ok(mtu)) => mtu,
        Ok(Err(e)) => {
            log::info!("BlueZ does not report the ATT_MTU: {e}");
            None
        }
        Err(_) => None,
    }
}

fn read(device: &str) -> Result<Option<u16>, dbus::Error> {
    let bus = Connection::new_system()?;
    let objects = bus
        .with_proxy("org.bluez", "/", TIMEOUT)
        .get_managed_objects()?;
    let below = format!("/org/bluez/{device}/");
    let wanted = transfer_characteristic().to_string();
    let path = objects.into_iter().find_map(|(path, interfaces)| {
        let uuid = interfaces.get(CHARACTERISTIC)?.get("UUID")?.0.as_str()?;
        (path.starts_with(&below) && uuid.eq_ignore_ascii_case(&wanted)).then_some(path)
    });
    let Some(path) = path else {
        return Ok(None);
    };
    let characteristic = bus.with_proxy("org.bluez", path, TIMEOUT);
    let (socket, mtu): (OwnedFd, u16) =
        characteristic.method_call(CHARACTERISTIC, "AcquireWrite", (PropMap::new(),))?;
    drop(socket);
    // BlueZ refuses `WriteValue` until it has seen the end of the socket.
    for _ in 0..50 {
        use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
        match characteristic.get::<bool>(CHARACTERISTIC, "WriteAcquired") {
            Ok(true) => std::thread::sleep(Duration::from_millis(10)),
            _ => break,
        }
    }
    Ok(Some(mtu))
}
