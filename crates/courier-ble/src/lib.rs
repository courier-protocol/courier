//! BLE central adapter for gateways.
//!
//! Thin layer between `btleplug` and the gateway state machine: it turns scan results,
//! connections and notifications into [`BleEvent`]s and executes `courier_gateway::BleCentral`.
//! It contains no protocol logic.
//!
//! Not tested on hardware. Limits of `btleplug` 0.13:
//!
//! - It does not report whether an advertisement is connectable. The adapter reports `true`. A
//!   connection attempt to a device that is not connectable ends with a timeout.
//! - macOS and iOS give an identifier in place of the device address. The adapter therefore
//!   uses its own handles as `BleAddr` on every platform.
//!
//! The peripheral side of a device (GATT server on a microcontroller) is outside this
//! workspace; it implements `courier_core::io::BlePeripheral`.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod bluez;
mod central;

pub use central::{open, Central, Error};

use courier_core::consts::{PROFILE_L_UUID128, PROFILE_S_UUID16_TBD, TRANSFER_CHAR_UUID128};
use courier_gateway::{BleAddr, ConnId, Event};
use uuid::Uuid;

/// Service UUID of Profile L (Section 4.1).
pub fn profile_l_service() -> Uuid {
    Uuid::from_bytes(PROFILE_L_UUID128)
}

/// Service UUID of Profile S in its 128-bit form. PLACEHOLDER: the 16-bit UUID is not assigned
/// (Section 10).
pub fn profile_s_service_tbd() -> Uuid {
    btleplug::api::bleuuid::uuid_from_u16(PROFILE_S_UUID16_TBD)
}

/// UUID of the Courier Transfer characteristic (Section 4.2).
pub fn transfer_characteristic() -> Uuid {
    Uuid::from_bytes(TRANSFER_CHAR_UUID128)
}

/// Event of the adapter. It owns its data, so it can cross a channel.
#[derive(Clone, Debug, PartialEq)]
pub enum BleEvent {
    Advertisement {
        addr: BleAddr,
        data: Vec<u8>,
        rssi: Option<i16>,
    },
    Connected {
        addr: BleAddr,
        conn: ConnId,
        att_mtu: u16,
    },
    ConnectFailed {
        addr: BleAddr,
    },
    Frame {
        conn: ConnId,
        data: Vec<u8>,
    },
    WritesDone {
        conn: ConnId,
    },
    MtuChanged {
        conn: ConnId,
        att_mtu: u16,
    },
    Disconnected {
        conn: ConnId,
    },
}

impl BleEvent {
    /// The event for `Gateway::handle`.
    pub fn as_event(&self) -> Event<'_> {
        match *self {
            BleEvent::Advertisement {
                addr,
                ref data,
                rssi,
            } => Event::Advertisement {
                addr,
                data,
                rssi,
                connectable: true,
            },
            BleEvent::Connected {
                addr,
                conn,
                att_mtu,
            } => Event::Connected {
                addr,
                conn,
                att_mtu,
            },
            BleEvent::ConnectFailed { addr } => Event::ConnectFailed { addr },
            BleEvent::Frame { conn, ref data } => Event::Frame { conn, data },
            BleEvent::WritesDone { conn } => Event::WritesDone { conn },
            BleEvent::MtuChanged { conn, att_mtu } => Event::MtuChanged { conn, att_mtu },
            BleEvent::Disconnected { conn } => Event::Disconnected { conn },
        }
    }
}

/// Restores the AD structure from the service data that `btleplug` reports. `None` for data
/// that is not from a Courier device.
fn advertising_data(uuid: &Uuid, data: &[u8]) -> Option<Vec<u8>> {
    let (ty, id): (u8, Vec<u8>) = if *uuid == profile_l_service() {
        (0x21, PROFILE_L_UUID128.iter().rev().copied().collect())
    } else if *uuid == profile_s_service_tbd() {
        (0x16, PROFILE_S_UUID16_TBD.to_le_bytes().to_vec())
    } else {
        return None;
    };
    let mut ad = vec![0, ty];
    ad.extend(id);
    ad.extend_from_slice(data);
    ad[0] = u8::try_from(ad.len() - 1).ok()?;
    courier_core::adv::parse(&ad)?;
    Some(ad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use courier_core::adv::{encode, parse, AdvFlags, AdvPayload, Profile};
    use courier_core::Eid;

    #[test]
    fn uuids_match_the_specification() {
        assert_eq!(
            profile_l_service().to_string(),
            "c616955a-b6d2-418a-b730-52c9e8818982"
        );
        assert_eq!(
            transfer_characteristic().to_string(),
            "6618bec3-cc2b-4b70-a36a-a9809677fdec"
        );
        assert_eq!(
            profile_s_service_tbd().to_string(),
            "0000ffff-0000-1000-8000-00805f9b34fb"
        );
    }

    #[test]
    fn service_data_becomes_advertising_data() {
        let eid = Eid::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        for (profile, uuid, start) in [
            (Profile::L, profile_l_service(), 21),
            (Profile::S, profile_s_service_tbd(), 11),
        ] {
            let p = AdvPayload::new(profile, AdvFlags::v1(), [9, 8, 7, 6], eid);
            let mut air = [0; 31];
            let n = encode(profile, &p, &mut air);
            // The operating system removes the UUID from the service data.
            let ad = advertising_data(&uuid, &air[start..n]).unwrap();
            assert_eq!(parse(&ad), Some((profile, p)));
        }
        assert_eq!(advertising_data(&profile_l_service(), &[]), None);
        assert_eq!(advertising_data(&profile_l_service(), &[0; 300]), None);
        assert_eq!(advertising_data(&Uuid::nil(), &[1; 10]), None);
    }
}
