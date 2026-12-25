//! Messages of the firmware update profile (Appendix A). Feature `fw-update`.
//!
//! The server distributes a signed manifest. It does not check or create SUIT manifests.

use crate::{
    CryptoRng, DeviceId, Error, Instant, RequestHandle, RngCore, SendOptions, Server, Store,
    UplinkRequest,
};
use courier_core::coap::{BodyBuilder, CF_CBOR, CODE_POST, OPT_CONTENT_FORMAT};
use courier_core::consts::{FW_URI_PATH, MSG_MAX};
pub use courier_core::fw::{FetchArgs, FwAction, FwControl, FwOffer, FwState, FwStatus, Install};

fn body(payload: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; MSG_MAX + 64];
    let n = BodyBuilder::new(&mut out)
        .path(&FW_URI_PATH)
        .option_uint(OPT_CONTENT_FORMAT, CF_CBOR as u32)
        .payload(payload)
        .map_err(|_| Error::TooLarge)?;
    out.truncate(n);
    Ok(out)
}

impl<R: RngCore + CryptoRng, S: Store> Server<R, S> {
    /// Sends `fw-offer`. The manifest names a blob, see [`Server::add_blob`].
    pub fn offer_firmware(
        &mut self,
        now: Instant,
        device: &DeviceId,
        offer: &FwOffer<'_>,
        options: SendOptions,
    ) -> Result<RequestHandle, Error> {
        let mut b = [0u8; MSG_MAX];
        let n = offer.encode(&mut b).map_err(|_| Error::TooLarge)?;
        self.send_request(now, device, CODE_POST, &body(&b[..n])?, options)
    }

    /// Sends `fw-control`. The device asks for a fresh request with Echo (Section 5.5). The
    /// server repeats the request itself.
    pub fn control_firmware(
        &mut self,
        now: Instant,
        device: &DeviceId,
        control: FwControl,
        options: SendOptions,
    ) -> Result<RequestHandle, Error> {
        let mut b = [0u8; 32];
        let n = control.encode(&mut b).map_err(|_| Error::Format)?;
        self.send_request(now, device, CODE_POST, &body(&b[..n])?, options)
    }
}

/// The `fw-status` in an uplink. `None` if the request is for another resource or malformed. The
/// application answers it with 2.04.
pub fn status(request: &UplinkRequest<'_>) -> Option<FwStatus> {
    if request.code != CODE_POST || !request.body.path_is(&FW_URI_PATH) {
        return None;
    }
    FwStatus::decode(request.body.payload()).ok()
}
