//! Layout of the structures that Rust and C share, as numbers.
//!
//! `src/abi_check.c` holds the same table. If one side changes a structure, the build of
//! that side fails until both tables and `ABI_VERSION` are changed.

use crate::api::{RsConfig, RsStatus};
use crate::port::{AdvSet, FwManifestC, FwTrust, Request, Response};
use core::mem::{offset_of, size_of};

/// Size of a pointer. The offsets behind a pointer depend on it.
const P: usize = size_of::<usize>();

macro_rules! layout {
    ($t:ty, $size:expr, $($field:ident: $offset:expr),+) => {
        const _: () = {
            assert!(size_of::<$t>() == $size);
            $(assert!(offset_of!($t, $field) == $offset);)+
        };
    };
}

layout!(RsConfig, 12, profile: 0, blob: 1, control_interval_s: 4, adv_interval_idle_us: 8);
layout!(RsStatus, 12, state: 0, has_identity: 1, bindings: 2, active: 3, connection_budget: 4,
    eid_counter: 8);
layout!(AdvSet, 40, data: 0, len: 31, connectable: 32, interval_us: 36);
layout!(Request, 5 * P, binding: 0, code: 1, options: P, options_len: 2 * P, payload: 3 * P,
    payload_len: 4 * P);
layout!(Response, 4 * P, code: 0, buf: P, cap: 2 * P, len: 3 * P);
layout!(FwTrust, 163, vendor_id: 0, class_id: 16, author_keys: 32, author_key_count: 162);
layout!(FwManifestC, 104, sequence: 0, digest: 8, image_digest: 40, image_size: 72,
    blob_size: 76, blob_id: 80, encrypted: 96);

// Storage area of the application data, `COURIER_AREA_APP` in C.
const _: () = assert!(courier_core::io::Area::App as u8 == 9);
