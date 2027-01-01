//! Wait requests (Section 6.8) over real TLS connections on the loopback interface, with a device
//! that has a context.

use courier_core::coap::{Body, BodyBuilder, CODE_POST};
use courier_core::io::{Storage, StorageKey};
use courier_core::sync::{Near, SyncRequest, Uplink, WaitRequest};
use courier_core::{Eid, Instant};
use courier_gateway::{NetError, NetRequest, NetResponse, NetResult, RequestId};
use courier_gateway::{ServerName, SyncResponse, Transport};
use courier_net::client::{ClientConfig, HttpsTransport};
use courier_net::server::{serve_with, tls_config, ServeOptions, Service, Shared};
use courier_security::cred::{StaticKey, CRED_MAX};
use courier_security::device::DeviceContexts;
use courier_security::edhoc::{Accept, InitiatorSession};
use courier_security::index::UplinkClass;
use courier_security::transport;
use courier_server::{
    Application, Config, CtlUp, DeviceId, Identity, MemoryStore, SendOptions, Server, SyncReply,
};
use rand_core::OsRng;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

const NAME: &str = "iot.example.com";
type Srv = Shared<OsRng, MemoryStore, NoApp>;

fn name() -> ServerName {
    ServerName::new(NAME).unwrap()
}

struct NoApp;
impl Application for NoApp {
    fn uplink(
        &mut self,
        _: Instant,
        _: courier_server::UplinkRequest<'_>,
    ) -> courier_server::AppResponse {
        unreachable!("the tests send only the handshake")
    }
    fn downlink_done(
        &mut self,
        _: Instant,
        _: courier_server::RequestHandle,
        _: courier_server::DownlinkResult<'_>,
    ) {
    }
}

#[derive(Default)]
struct Flash(HashMap<StorageKey, Vec<u8>>);
impl Storage for Flash {
    type Error = ();
    fn load(&mut self, key: StorageKey, buf: &mut [u8]) -> Result<Option<usize>, ()> {
        Ok(self.0.get(&key).map(|v| {
            buf[..v.len()].copy_from_slice(v);
            v.len()
        }))
    }
    fn store(&mut self, key: StorageKey, value: &[u8]) -> Result<(), ()> {
        self.0.insert(key, value.to_vec());
        Ok(())
    }
    fn remove(&mut self, key: StorageKey) -> Result<(), ()> {
        self.0.remove(&key);
        Ok(())
    }
}

/// Registers a device and runs its handshake. Returns its EIDs for the counter values 1000 to
/// 1002.
fn enrol(s: &Srv, seed: u8) -> (DeviceId, [Eid; 3]) {
    let key = StaticKey::generate(&mut OsRng);
    let mut cred = vec![0; CRED_MAX];
    let n = key
        .ccs("dev", &[seed, 1, 2, 3, 4, 5, 6, 7], &mut cred)
        .unwrap();
    cred.truncate(n);
    let (id, cred_r) = s.with(|s, _, _| {
        let id = s.add_device(&cred).unwrap();
        (id, s.identity().cred_r.clone())
    });
    let up = |eid: Eid, msg: &[u8]| -> Vec<u8> {
        let r = SyncRequest {
            uplinks: vec![Uplink {
                eid,
                age: Some(0),
                msg: msg.to_vec(),
            }],
            ..Default::default()
        };
        match s.sync(Ipv4Addr::LOCALHOST.into(), &r.encode().unwrap()) {
            SyncReply::Ok(mut r) => r.downlinks.remove(0).msg,
            other => panic!("{other:?}"),
        }
    };
    let mut flash = Flash::default();
    let mut ctx = DeviceContexts::create(0, &mut flash).unwrap();
    let (mut b, mut out) = ([0; 512], [0; 1024]);
    let (session, n) = InitiatorSession::start(&mut OsRng, 0, &mut b).unwrap();
    let m1 = b[..n].to_vec();
    let n = transport::message_1_request(&[1, 2], &m1, &mut out).unwrap();
    let r = up(courier_core::ids::eid_hs(&m1), &out[..n]);
    let msg = courier_core::coap::Message::parse(&r).unwrap();
    let m2 = transport::parse_message_2_body(msg.code, &msg.body).unwrap();
    let (h, n) = session
        .process_message_2(
            &mut OsRng,
            m2,
            key.private_bytes(),
            &cred,
            false,
            Accept::Pinned(&[&cred_r]),
            &mut b,
        )
        .unwrap();
    let m3 = b[..n].to_vec();
    ctx.install_pending(&h, &mut flash).unwrap();
    let ctl = CtlUp {
        n: 1000,
        home_version: 1,
        max_msg: Some(1152),
        ..Default::default()
    };
    let (mut c, mut inner, mut p) = ([0; 64], [0; 128], [0; 512]);
    let n = ctl.encode(&mut c).unwrap();
    let inner_len = transport::control_body(&c[..n], &mut inner).unwrap();
    let body = Body::parse(&inner[..inner_len]).unwrap();
    let n = h
        .base_context()
        .unwrap()
        .protect_request(CODE_POST, &body, &mut p)
        .unwrap();
    let n = transport::combined_request(&[3, 4], &m3, &p[..n], &mut out).unwrap();
    let r = up(Eid::full([1; 8]), &out[..n]);
    let msg = courier_core::coap::Message::parse(&r).unwrap();
    let (mut w, mut p) = ([0; 2048], [0; 2048]);
    ctx.complete_handshake(Instant::ZERO, &msg, &mut w, &mut p, &mut flash)
        .unwrap();
    // The first control request under the new context makes it the current one of the server.
    let eids = {
        let keys = ctx.current_keys().unwrap();
        [1000, 1001, 1002].map(|n| keys.eid(n))
    };
    let body = Body::parse(&inner[..inner_len]).unwrap();
    let class = UplinkClass::Protocol;
    let u = ctx
        .protect_request(class, &[5, 6], CODE_POST, &body, &mut out, &mut flash)
        .unwrap();
    up(eids[0], &out[..u.len]);
    (id, eids)
}

fn call(s: &Srv, device: &DeviceId) -> courier_server::RequestHandle {
    let mut b = [0; 64];
    let n = BodyBuilder::new(&mut b).payload(b"call").unwrap();
    s.with(|s, _, now| s.send_request(now, device, CODE_POST, &b[..n], SendOptions::default()))
        .unwrap()
}

fn shared(f: impl FnOnce(&mut Config)) -> Arc<Srv> {
    let mut c = Config::new(name());
    c.wait = true;
    f(&mut c);
    let static_key = StaticKey::generate(&mut OsRng);
    let mut cred_r = vec![0; CRED_MAX];
    let n = static_key.ccs(NAME, &[1], &mut cred_r).unwrap();
    cred_r.truncate(n);
    let s = Server::new(c, Identity { static_key, cred_r }, OsRng);
    Arc::new(Shared::new(s, NoApp))
}

/// Serves `s`. Returns the settings for its clients.
fn start(s: &Arc<Srv>, options: ServeOptions) -> ClientConfig {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![NAME.to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at: SocketAddr = l.local_addr().unwrap();
    let tls = tls_config(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
    tokio::spawn(serve_with(l, tls, s.clone(), options));
    let mut c = ClientConfig::default();
    c.allow_private_for = vec![name()];
    c.roots = Some(vec![
        reqwest::Certificate::from_pem(cert.pem().as_bytes()).unwrap()
    ]);
    c.hosts = [(NAME.to_string(), at)].into();
    c
}

fn wait(eid: Eid) -> NetRequest {
    NetRequest::Wait {
        name: name(),
        body: WaitRequest {
            near: vec![Near { eid, held: vec![] }],
            downlink_budget: None,
        },
    }
}

type Results = UnboundedReceiver<(RequestId, NetResult)>;

async fn result(rx: &mut Results, seconds: u64) -> Option<NetResult> {
    let r = tokio::time::timeout(Duration::from_secs(seconds), rx.recv()).await;
    r.ok().map(|r| r.unwrap().1)
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not reached: {what}");
}

fn tags(r: Option<NetResult>) -> Vec<Vec<[u8; 8]>> {
    match r {
        Some(Ok(NetResponse::Sync(SyncResponse { downlinks, .. }))) => {
            downlinks.into_iter().map(|d| d.tags).collect()
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_answers_an_open_request_at_once() {
    let s = shared(|_| {});
    let (device, eids) = enrol(&s, 1);
    let c = start(&s, ServeOptions::default());
    let (mut t, mut rx) = HttpsTransport::new(c);
    t.start(RequestId(1), wait(eids[1]));
    until("the open request", || s.open_waits() == 1).await;
    assert_eq!(result(&mut rx, 1).await, None, "the server holds it");
    let before = std::time::Instant::now();
    call(&s, &device);
    let r = result(&mut rx, 5).await;
    let took = before.elapsed();
    println!("from the release to the answer at the gateway: {took:?}");
    assert!(took < Duration::from_secs(1));
    assert_eq!(tags(r), [[eids[1].tag()]]);
    assert_eq!(s.open_waits(), 0);
    // Pending now: the next request gets its answer at once.
    t.start(RequestId(2), wait(eids[2]));
    assert_eq!(tags(result(&mut rx, 5).await), [[eids[2].tag()]]);
}

/// The second gateway gets the request after 5 s. Nobody calls the server in this time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_other_gateway_follows_after_5_s() {
    let s = shared(|_| {});
    let (device, eids) = enrol(&s, 1);
    let c = start(&s, ServeOptions::default());
    let (mut t1, mut rx1) = HttpsTransport::new(c.clone());
    let (mut t2, mut rx2) = HttpsTransport::new(c);
    t1.start(RequestId(1), wait(eids[0]));
    t2.start(RequestId(1), wait(eids[0]));
    until("the open requests", || s.open_waits() == 2).await;
    let before = std::time::Instant::now();
    call(&s, &device);
    let (first, other) = tokio::select! {
        r = rx1.recv() => (r, &mut rx2),
        r = rx2.recv() => (r, &mut rx1),
    };
    assert!(before.elapsed() < Duration::from_secs(1));
    assert_eq!(tags(first.map(|r| r.1)).len(), 1);
    assert_eq!(tags(result(other, 10).await).len(), 1);
    let took = before.elapsed().as_millis();
    assert!((4_900..7_000).contains(&took), "{took} ms");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_or_lost_request_gives_its_place_back() {
    let s = shared(|c| c.limits.waits_per_prefix = 1);
    let (_, eids) = enrol(&s, 1);
    let c = start(&s, ServeOptions::default());
    let (mut t, mut rx) = HttpsTransport::new(c.clone());
    for i in 0..5 {
        t.start(RequestId(i), wait(eids[0]));
        until("the open request", || s.open_waits() == 1).await;
        // Above the limit.
        t.start(RequestId(100 + i), wait(eids[0]));
        let busy = NetError::Overloaded {
            retry_after_s: Some(50),
        };
        assert_eq!(result(&mut rx, 5).await, Some(Err(busy)));
        t.cancel(RequestId(i));
        until("the end of the request", || s.open_waits() == 0).await;
    }
    assert!(rx.try_recv().is_err(), "no result of a cancelled request");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_the_open_requests() {
    let s = shared(|_| {});
    let (_, eids) = enrol(&s, 1);
    let (mut t, mut rx) = HttpsTransport::new(start(&s, ServeOptions::default()));
    t.start(RequestId(1), wait(eids[0]));
    until("the open request", || s.open_waits() == 1).await;
    s.close_waits();
    let stopped = Some(Err(NetError::Overloaded {
        retry_after_s: Some(5),
    }));
    assert_eq!(result(&mut rx, 5).await, stopped);
    t.start(RequestId(2), wait(eids[0]));
    assert_eq!(result(&mut rx, 5).await, stopped);
    assert_eq!(s.open_waits(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_the_resource() {
    let s = shared(|c| c.wait = false);
    let (mut t, mut rx) = HttpsTransport::new(start(&s, ServeOptions::default()));
    t.start(RequestId(1), wait(Eid::full([1; 8])));
    assert_eq!(result(&mut rx, 5).await, Some(Err(NetError::Rejected)));
    assert!(!s.consent().wait);
}

/// The server ends the request after 50 s, although its limit for other requests is 2 s. 52 s of
/// real time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_after_50_s() {
    let s = shared(|_| {});
    let (_, eids) = enrol(&s, 1);
    let options = ServeOptions {
        request_timeout: Duration::from_secs(2),
        ..ServeOptions::default()
    };
    let (mut t, mut rx) = HttpsTransport::new(start(&s, options));
    let before = std::time::Instant::now();
    t.start(RequestId(1), wait(eids[0]));
    let r = result(&mut rx, 60).await;
    assert_eq!(r, Some(Ok(NetResponse::Sync(SyncResponse::default()))));
    let took = before.elapsed().as_secs();
    assert!((50..53).contains(&took), "{took}");
    assert_eq!(s.open_waits(), 0);
}

/// Resident memory of this process in bytes.
fn resident() -> u64 {
    let pid = std::process::id().to_string();
    let ps = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .unwrap();
    let kib: u64 = String::from_utf8(ps.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    kib * 1024
}

/// Measurement: `cargo test --release -p courier-net --test wait -- --ignored --nocapture`.
///
/// The server runs in this process. The gateways run in a second process, so that only the
/// server counts.
#[test]
#[ignore = "measurement"]
fn memory_of_2000_gateways() {
    const GATEWAYS: usize = 2000;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .enable_all()
        .build()
        .unwrap();
    if let Ok(at) = std::env::var("WAIT_CLIENTS") {
        return runtime.block_on(clients(GATEWAYS, &at));
    }
    runtime.block_on(async {
        let s = shared(|c| {
            c.limits.waits_total = GATEWAYS;
            c.limits.waits_per_prefix = GATEWAYS;
            c.limits.sync_burst = 1_000_000;
        });
        let devices: Vec<_> = (0..20).map(|i| enrol(&s, i)).collect();
        let options = ServeOptions {
            max_connections: GATEWAYS + 10,
            max_connections_per_prefix: GATEWAYS + 10,
            ..ServeOptions::default()
        };
        let c = start(&s, options);
        let eids: Vec<String> = devices.iter().map(|d| hex(d.1[0].as_slice())).collect();
        let before = resident();
        let run = |eids: &str| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "memory_of_2000_gateways", "--nocapture"])
                .env("WAIT_CLIENTS", format!("{} {eids}", c.hosts[NAME]))
                .spawn()
                .unwrap()
        };
        let mut child = run(&eids.join(" "));
        for _ in 0..600 {
            if s.open_waits() == GATEWAYS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(s.open_waits(), GATEWAYS);
        let all = resident();
        println!(
            "{GATEWAYS} gateways with one connection and one open request each: {} KiB each ({} MiB before, {} MiB with them)",
            (all - before) / 1024 / GATEWAYS as u64,
            before >> 20,
            all >> 20
        );
        // 100 gateways wait for each device. The first answer, and the answer for the others.
        let start = std::time::Instant::now();
        call(&s, &devices[0].0);
        println!("release of a request: {:?} under the lock", start.elapsed());
        until("the first answer", || s.open_waits() == GATEWAYS - 1).await;
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(s.open_waits(), GATEWAYS - 100);
        child.kill().unwrap();
        child.wait().unwrap();
        until("the end of all requests", || s.open_waits() == 0).await;
    });
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Opens one connection with one wait request per gateway. It accepts any certificate, because
/// only the memory of the server counts.
async fn clients(n: usize, arguments: &str) {
    let mut words = arguments.split(' ');
    let at: SocketAddr = words.next().unwrap().parse().unwrap();
    let eids: Vec<Eid> = words
        .map(|w| {
            let b: Vec<u8> = (0..w.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&w[i..i + 2], 16).unwrap())
                .collect();
            Eid::full(b.try_into().unwrap())
        })
        .collect();
    let mut running = Vec::new();
    for i in 0..n {
        let client = reqwest::Client::builder()
            .tls_danger_accept_invalid_certs(true)
            .no_proxy()
            .resolve(NAME, at)
            .build()
            .unwrap();
        let body = WaitRequest {
            near: vec![Near {
                eid: eids[i % eids.len()],
                held: vec![],
            }],
            downlink_budget: None,
        };
        let request = client
            .post(format!("https://{NAME}/.well-known/courier/wait"))
            .header("content-type", "application/cbor")
            .body(body.encode().unwrap());
        running.push(tokio::spawn(async move {
            let _ = request.send().await;
            // The connection stays open as that of a real gateway.
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(client);
        }));
        if i % 50 == 49 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    for r in running {
        let _ = r.await;
    }
}
