//! The application behind the C callbacks. This module contains no `unsafe` code.

#[cfg(feature = "fw-update")]
use crate::image;
use crate::port::{self, Request};
use courier_core::coap::CODE_INTERNAL_ERROR;
use courier_device::{
    AppResponse, Application, BindingEvent, BindingId, Body, Duration, Freshness, UplinkId,
    UplinkResult,
};

/// Forwards every call of the state machine to a `courier_port_app_*` function.
#[derive(Clone, Copy, Default)]
pub(crate) struct PortApp;

fn request(binding: BindingId, code: u8, body: &Body<'_>) -> Request {
    let (options, payload) = (body.options_raw(), body.payload());
    // The pointers stay valid while `body` is borrowed, which covers the call of the port
    // function in the same expression of the caller.
    Request {
        binding: binding.0,
        code,
        reserved: [0; 2],
        options: options.as_ptr(),
        options_len: options.len(),
        payload: payload.as_ptr(),
        payload_len: payload.len(),
    }
}

impl Application for PortApp {
    fn freshness(&mut self, binding: BindingId, code: u8, body: &Body<'_>) -> Freshness {
        match port::app::freshness(&request(binding, code, body)) {
            0 => Freshness::None,
            s => Freshness::Echo(Duration::from_secs(u64::from(s))),
        }
    }

    fn request(
        &mut self,
        binding: BindingId,
        code: u8,
        body: &Body<'_>,
        response: &mut [u8],
    ) -> AppResponse {
        let (code, len) = port::app::request(&request(binding, code, body), response);
        // The application is trusted, but a wrong length or a malformed option must not reach
        // the OSCORE layer.
        match response.get(..len).map(Body::parse) {
            Some(Ok(_)) => AppResponse { code, len },
            _ => AppResponse {
                code: CODE_INTERNAL_ERROR,
                len: 0,
            },
        }
    }

    fn uplink_done(&mut self, id: UplinkId, result: UplinkResult<'_>) {
        match result {
            UplinkResult::Response { code, body } => {
                port::app::uplink_done(id.0, 0, code, body.payload())
            }
            UplinkResult::Expired => port::app::uplink_done(id.0, 1, 0, &[]),
        }
    }

    fn binding_event(&mut self, binding: BindingId, event: BindingEvent) {
        let e = match event {
            BindingEvent::Created => 0,
            BindingEvent::ContextActive => 1,
            BindingEvent::Deleted => 2,
        };
        port::app::binding_event(binding.0, e);
    }

    #[cfg(feature = "blob")]
    fn blob_block(&mut self, id: &[u8; 16], offset: u32, data: &[u8]) -> bool {
        port::app::blob_block(id, offset, data)
    }

    #[cfg(feature = "blob")]
    fn blob_complete(&mut self, binding: BindingId, id: &[u8; 16]) {
        port::app::blob_complete(binding.0, id);
    }

    /// The manifest is verified here, in the application image, before any block is fetched.
    /// The bootloader verifies the installed image a second time with its own key.
    #[cfg(feature = "fw-update")]
    fn fw_verify_manifest(
        &mut self,
        envelope: &[u8],
    ) -> Result<courier_device::FwManifest, (u64, i32)> {
        use courier_suit::{AuthorKey, Trust, AUTHOR_KEYS};
        let unverified = || courier_suit::unverified_sequence(envelope).unwrap_or(0);
        let Some(t) = port::app::fw_trust() else {
            return Err((unverified(), courier_device::fw_error::UNSUPPORTED));
        };
        let keys = t.author_keys.map(AuthorKey);
        let n = usize::from(t.author_key_count).min(AUTHOR_KEYS);
        let trust = Trust {
            author_keys: keys.get(..n).unwrap_or_default(),
            vendor_id: t.vendor_id,
            class_id: t.class_id,
        };
        match courier_suit::verify(envelope, &trust) {
            Ok(m) => Ok(courier_device::FwManifest {
                sequence: m.sequence,
                digest: m.digest,
                image_digest: m.image_digest,
                image_size: m.image_size,
                fetch: m.fetch,
            }),
            Err(e) => Err((unverified(), e.code())),
        }
    }

    #[cfg(feature = "fw-update")]
    fn fw_image_max(&mut self) -> u32 {
        port::app::fw_image_max()
    }

    #[cfg(feature = "fw-update")]
    fn fw_block(
        &mut self,
        _manifest: &courier_device::FwManifest,
        offset: u32,
        data: &[u8],
        key: Option<&courier_device::FwKey>,
    ) -> bool {
        image::store_block(offset, data, key)
    }

    /// The digest covers the bytes that were read back from the memory.
    #[cfg(feature = "fw-update")]
    fn fw_image_ok(&mut self, manifest: &courier_device::FwManifest) -> bool {
        image::matches(image::NEW, manifest)
    }

    /// The image can wait in its slot for days before the server activates it. The digest is
    /// therefore checked again here. A changed image is not installed; the update then ends as a
    /// failed trial boot.
    #[cfg(feature = "fw-update")]
    fn fw_install(&mut self, manifest: &courier_device::FwManifest) {
        let ok = image::matches(image::NEW, manifest);
        port::app::fw_install(&fw::manifest(manifest), ok);
    }

    #[cfg(feature = "fw-update")]
    fn fw_new_image_runs(&mut self, manifest: &courier_device::FwManifest) -> Option<bool> {
        Some(image::matches(image::RUNNING, manifest))
    }

    /// The new image confirms itself to MCUboot after its local test. MCUboot then has no way
    /// back: it refuses an image with a lower version.
    #[cfg(feature = "fw-update")]
    fn fw_can_restore(&mut self) -> bool {
        false
    }

    #[cfg(feature = "fw-update")]
    fn fw_restore_previous(&mut self) {
        port::app::fw_restore_previous();
    }

    #[cfg(feature = "fw-update")]
    fn fw_running_digest(&mut self) -> Option<[u8; 8]> {
        image::running_digest()
    }
}

#[cfg(feature = "fw-update")]
mod fw {
    use crate::port::FwManifestC;

    pub fn manifest(m: &courier_device::FwManifest) -> FwManifestC {
        FwManifestC {
            sequence: m.sequence,
            digest: m.digest,
            image_digest: m.image_digest,
            image_size: m.image_size,
            blob_size: m.fetch.size,
            blob_id: m.fetch.blob_id,
            encrypted: u8::from(m.fetch.counter.is_some()),
            reserved: [0; 7],
        }
    }
}
