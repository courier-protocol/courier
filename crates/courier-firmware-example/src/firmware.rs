//! The main loop: one event at a time, no heap, no threads.

use crate::board::{self, Flash, Input, Radio, Random};
use courier_core::coap::{BodyBuilder, CODE_CHANGED, CODE_NOT_FOUND, CODE_POST};
use courier_core::consts::{ECHO_LIFETIME_ACTION, FRAME_MAX};
use courier_core::time::{earliest, Duration};
use courier_device::{
    AppResponse, Application, BindingEvent, BindingId, Body, Config, Device, Event, Freshness,
    UplinkId, UplinkResult,
};
use panic_halt as _;

const REPORT_INTERVAL: Duration = Duration::from_mins(15);

/// The application: it reports a counter and switches a light.
#[derive(Default)]
struct App {
    light: bool,
    answered: u32,
}

impl Application for App {
    fn freshness(&mut self, _: BindingId, _: u8, _: &Body<'_>) -> Freshness {
        // The light is a physical effect: an old request must not switch it (Section 5.5).
        Freshness::Echo(ECHO_LIFETIME_ACTION)
    }
    fn request(&mut self, _: BindingId, _: u8, r: &Body<'_>, _: &mut [u8]) -> AppResponse {
        let known = r.path_is(&["light"]);
        if known {
            self.light = r.payload() == b"1";
        }
        AppResponse {
            code: if known { CODE_CHANGED } else { CODE_NOT_FOUND },
            len: 0,
        }
    }
    fn uplink_done(&mut self, _: UplinkId, _: UplinkResult<'_>) {
        self.answered = self.answered.wrapping_add(1);
    }
    fn binding_event(&mut self, _: BindingId, _: BindingEvent) {}
}

#[cortex_m_rt::entry]
fn main() -> ! {
    let mut radio = Radio;
    let mut app = App::default();
    // The identity and the first binding come from the manufacture (Section 8.1).
    let mut device = Device::new(Config::default(), Flash, Random);
    device.handle(board::now(), Event::Boot, &mut radio, &mut app);

    let mut frame = [0u8; FRAME_MAX];
    let mut report_at = board::now();
    loop {
        let now = board::now();
        if now.reached(report_at) {
            report_at = now + REPORT_INTERVAL;
            let mut b = [0u8; 16];
            let n = BodyBuilder::new(&mut b)
                .path(&["n"])
                .payload(&app.answered.to_be_bytes());
            if let Some(body) = n.ok().and_then(|n| Body::parse(b.get(..n)?).ok()) {
                // If the queue is full, the next report has the newer value.
                let _ = device.send(now, BindingId(0), CODE_POST, &body, None);
            }
        }
        let input = board::wait(
            earliest(device.next_deadline(), Some(report_at)),
            &mut frame,
        );
        let event = match input {
            Input::Connected => Event::Connected,
            Input::NotificationsEnabled { att_mtu } => Event::NotificationsEnabled { att_mtu },
            Input::Frame(n) => Event::Frame(frame.get(..n).unwrap_or_default()),
            Input::Disconnected => Event::Disconnected,
            Input::Timeout => Event::Tick,
        };
        device.handle(board::now(), event, &mut radio, &mut app);
    }
}
