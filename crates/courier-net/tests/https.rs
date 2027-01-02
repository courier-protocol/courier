//! Client and server over real TLS connections on the loopback interface.

use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use courier_core::sync::{Consent, SyncRequest, SyncResponse, Uplink};
use courier_core::Eid;
use courier_gateway::{NetError, NetRequest, NetResponse, NetResult, RequestId};
use courier_gateway::{ServerName, Transport};
use courier_net::client::{ClientConfig, HttpsTransport};
use courier_net::server::{serve, serve_with, tls_config, ServeOptions, Service, Shared};
use courier_security::cred::{StaticKey, CRED_MAX};
use courier_server::store::{Body, Key, Op, Store, StoreError, Value};
use courier_server::{Application, Config, Identity, MemoryStore, Server, SyncReply};
use rand_core::OsRng;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

const NAME: &str = "iot.example.com";

/// A private CA and a certificate for one name.
struct Pki {
    ca: Vec<u8>,
    chain: Vec<u8>,
    key: Vec<u8>,
}

fn pki(name: &str) -> Pki {
    let mut ca = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    let cert = cert.signed_by(&key, &issuer).unwrap();
    Pki {
        ca: ca_pem.into_bytes(),
        chain: cert.pem().into_bytes(),
        key: key.serialize_pem().into_bytes(),
    }
}

fn listen() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    (l, a)
}

fn config(pki: &Pki, at: SocketAddr) -> ClientConfig {
    let mut c = ClientConfig::default();
    c.allow_private_for = vec![name()];
    c.roots = Some(vec![reqwest::Certificate::from_pem(&pki.ca).unwrap()]);
    c.hosts = [(NAME.to_string(), at)].into();
    c
}

fn name() -> ServerName {
    ServerName::new(NAME).unwrap()
}

fn sync(uplinks: Vec<Uplink>) -> NetRequest {
    NetRequest::Sync {
        name: name(),
        body: SyncRequest {
            sightings: Vec::new(),
            uplinks,
            downlink_budget: None,
            carry_time: None,
        },
    }
}

async fn ask(config: ClientConfig, requests: Vec<NetRequest>) -> Vec<NetResult> {
    let (mut t, mut rx) = HttpsTransport::new(config);
    let mut out = Vec::new();
    for (i, r) in requests.into_iter().enumerate() {
        t.start(RequestId(i as u64), r);
        let (id, result) = rx.recv().await.unwrap();
        assert_eq!(id, RequestId(i as u64));
        out.push(result);
    }
    out
}

struct NoApp;
impl Application for NoApp {
    fn uplink(
        &mut self,
        _: courier_core::Instant,
        _: courier_server::UplinkRequest<'_>,
    ) -> courier_server::AppResponse {
        unreachable!("the tests send no valid uplink")
    }
    fn downlink_done(
        &mut self,
        _: courier_core::Instant,
        _: courier_server::RequestHandle,
        _: courier_server::DownlinkResult<'_>,
    ) {
    }
}

/// A real Courier server with one blob, and the blob with its id.
fn courier_server() -> (Shared<OsRng, MemoryStore, NoApp>, Vec<u8>, [u8; 16]) {
    let mut c = Config::new(name());
    c.blobs = true;
    let static_key = StaticKey::generate(&mut OsRng);
    let mut cred_r = vec![0; CRED_MAX];
    let n = static_key.ccs(NAME, &[1], &mut cred_r).unwrap();
    cred_r.truncate(n);
    let mut s = Server::new(c, Identity { static_key, cred_r }, OsRng);
    let blob: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
    let id = s.add_blob(blob.clone()).unwrap().id;
    (Shared::new(s, NoApp), blob, id)
}

/// Serves a real Courier server. Returns its address, the blob and its id.
fn real_server(pki: &Pki) -> (SocketAddr, Vec<u8>, [u8; 16]) {
    let (shared, blob, id) = courier_server();
    let (l, at) = listen();
    let tls = tls_config(&pki.chain, &pki.key).unwrap();
    tokio::spawn(serve(l, tls, Arc::new(shared)));
    (at, blob, id)
}

/// Serves other answers than a Courier server does.
fn odd_server(pki: &Pki, app: Router) -> SocketAddr {
    odd_server_with(tls_config(&pki.chain, &pki.key).unwrap(), app)
}

fn odd_server_with(tls: rustls::ServerConfig, app: Router) -> SocketAddr {
    let (l, at) = listen();
    l.set_nonblocking(true).unwrap();
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls));
    let s = axum_server::from_tcp_rustls(l, tls).unwrap();
    tokio::spawn(s.serve(app.into_make_service()));
    at
}

#[tokio::test]
async fn all_resources_of_a_server() {
    let p = pki(NAME);
    let (at, blob, id) = real_server(&p);
    let part = |offset, len| NetRequest::BlobData {
        name: name(),
        blob_id: id,
        offset,
        len,
    };
    let r = ask(
        config(&p, at),
        vec![
            NetRequest::Consent { name: name() },
            sync(Vec::new()),
            NetRequest::BlobMap {
                name: name(),
                blob_id: id,
            },
            part(0, 4096),
            part(4096, 4096),
            part(8192, 4096),
            part(12_288, 4096),
            NetRequest::BlobMap {
                name: name(),
                blob_id: [0; 16],
            },
        ],
    )
    .await;
    let Ok(NetResponse::Consent(c)) = &r[0] else {
        panic!("{:?}", r[0])
    };
    assert_eq!((c.name.as_str(), c.blobs), (NAME, true));
    assert!(matches!(&r[1], Ok(NetResponse::Sync(s)) if s.downlinks.is_empty()));
    let Ok(NetResponse::Blob(map)) = &r[2] else {
        panic!("{:?}", r[2])
    };
    assert_eq!(courier_core::blob::blob_id(map), id);
    assert_eq!(r[3], Ok(NetResponse::Blob(blob[..4096].to_vec())));
    assert_eq!(r[4], Ok(NetResponse::Blob(blob[4096..8192].to_vec())));
    assert_eq!(r[5], Ok(NetResponse::Blob(blob[8192..].to_vec())));
    assert_eq!(r[6], Err(NetError::Failed));
    assert_eq!(r[7], Err(NetError::Failed));
}

/// Counts the requests and rejects them, as a real server does with a malformed body.
struct Fixed(Arc<Mutex<Vec<(IpAddr, usize)>>>, SyncReply);
impl Service for Fixed {
    fn consent(&self) -> Consent {
        unreachable!()
    }
    fn sync(&self, source: IpAddr, body: &[u8]) -> SyncReply {
        self.0.lock().unwrap().push((source, body.len()));
        self.1.clone()
    }
    fn sync_body_max(&self) -> usize {
        65_536
    }
    fn blob_map(&self, _: &[u8; 16]) -> Option<Vec<u8>> {
        None
    }
    fn blob_data(&self, _: &[u8; 16], _: usize, _: usize) -> Option<(usize, Vec<u8>)> {
        None
    }
}

#[tokio::test]
async fn status_codes_and_body_limit() {
    let p = pki(NAME);
    for (reply, expect) in [
        (SyncReply::Rejected, NetError::Rejected),
        (SyncReply::TooLarge, NetError::TooLarge),
        (
            SyncReply::Overloaded { retry_after_s: 77 },
            NetError::Overloaded {
                retry_after_s: Some(77),
            },
        ),
    ] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (l, at) = listen();
        let tls = tls_config(&p.chain, &p.key).unwrap();
        tokio::spawn(serve(l, tls, Arc::new(Fixed(seen.clone(), reply))));
        let uplink = Uplink {
            eid: Eid::short([1; 6]),
            age: None,
            msg: vec![7; 1000],
        };
        let r = ask(
            config(&p, at),
            vec![
                sync(Vec::new()),
                sync(vec![uplink.clone(); 60]),
                sync(vec![uplink; 70]),
            ],
        )
        .await;
        assert_eq!(r[..2], [Err(expect.clone()), Err(expect)]);
        // The third body is above the limit and does not reach the server.
        assert_eq!(r[2], Err(NetError::TooLarge));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|(ip, _)| ip.is_loopback()));
    }
}

/// Without a trusted connection no request leaves the gateway.
#[tokio::test]
async fn no_request_without_a_trusted_connection() {
    let p = pki(NAME);
    let count = Arc::new(AtomicUsize::new(0));
    let app = |count: &Arc<AtomicUsize>| {
        let c = count.clone();
        Router::new().fallback(move || {
            c.fetch_add(1, SeqCst);
            async { StatusCode::OK }
        })
    };
    let requests = || vec![NetRequest::Consent { name: name() }, sync(Vec::new())];
    let none = [Err(NetError::Connect), Err(NetError::Connect)];
    let at = odd_server(&p, app(&count));

    // The address filter: loopback, without the switch for a private deployment.
    let mut c = config(&p, at);
    c.allow_private_for.clear();
    assert_eq!(ask(c.clone(), requests()).await, none);
    // The permission of another name does not count.
    c.allow_private_for = vec![ServerName::new("other.example.com").unwrap()];
    assert_eq!(ask(c, requests()).await, none);
    // A certificate of another CA.
    let mut c = config(&p, at);
    c.roots = config(&pki(NAME), at).roots;
    assert_eq!(ask(c, requests()).await, none);
    // The trust store of the platform does not know the CA.
    let mut c = config(&p, at);
    c.roots = None;
    assert_eq!(ask(c, requests()).await, none);
    // A certificate for another name, from the trusted CA.
    let other = pki("other.example.com");
    let at = odd_server(&other, app(&count));
    assert_eq!(ask(config(&other, at), requests()).await, none);
    // A server that supports only TLS 1.2.
    let provider = tls_config(&p.chain, &p.key).unwrap();
    let old = {
        use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
        let chain = vec![CertificateDer::from_pem_slice(&p.chain).unwrap()];
        let key = PrivateKeyDer::from_pem_slice(&p.key).unwrap();
        rustls::ServerConfig::builder_with_provider(provider.crypto_provider().clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap()
    };
    let at = odd_server_with(old, app(&count));
    assert_eq!(ask(config(&p, at), requests()).await, none);
    // Nothing listens.
    let (l, at) = listen();
    drop(l);
    assert_eq!(ask(config(&p, at), requests()).await, none);
    assert_eq!(count.load(SeqCst), 0);
}

#[tokio::test]
async fn redirects_and_wrong_bodies() {
    let p = pki(NAME);
    let followed = Arc::new(AtomicUsize::new(0));
    let f = followed.clone();
    let consent = Consent {
        versions: vec![1],
        name: name(),
        validity: None,
        blobs: false,
        wait: false,
    };
    let consent = consent.encode().unwrap();
    let huge = vec![0u8; courier_net::SYNC_RESPONSE_MAX + 1];
    let small = SyncResponse::default().encode().unwrap();
    assert!(SyncResponse::decode(&small).is_ok());
    let app = Router::new()
        .route(
            "/.well-known/courier",
            get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/target")]) }),
        )
        .route(
            "/target",
            get(move || {
                f.fetch_add(1, SeqCst);
                async { ([(header::CONTENT_TYPE, "application/cbor")], consent) }
            }),
        )
        .route(
            "/.well-known/courier/sync",
            post(|| async { ([(header::CONTENT_TYPE, "application/cbor")], huge).into_response() }),
        )
        .route(
            "/.well-known/courier/blob/{id}/data",
            get(|| async { (StatusCode::PARTIAL_CONTENT, vec![0u8; 4096]) }),
        );
    let at = odd_server(&p, app);
    let r = ask(
        config(&p, at),
        vec![
            NetRequest::Consent { name: name() },
            sync(Vec::new()),
            NetRequest::BlobData {
                name: name(),
                blob_id: [0; 16],
                offset: 0,
                len: 4096,
            },
        ],
    )
    .await;
    assert_eq!(r[0], Err(NetError::Connect), "redirect");
    assert_eq!(followed.load(SeqCst), 0);
    assert_eq!(r[1], Err(NetError::Failed), "body above the limit");
    assert_eq!(r[2], Err(NetError::Failed), "206 without Content-Range");
    // The media type of a web page.
    let page = Router::new().fallback(|| async { ([(header::CONTENT_TYPE, "text/html")], small) });
    let at = odd_server(&p, page);
    assert_eq!(
        ask(config(&p, at), vec![sync(Vec::new())]).await,
        [Err(NetError::Failed)]
    );
}

/// A TLS 1.3 connection of a client that sends what the test gives it. The read limit makes a
/// test fail instead of wait if the server does not end the connection.
fn tls_client(
    pki: &Pki,
    at: SocketAddr,
) -> rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&pki.ca).unwrap())
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let tcp = std::net::TcpStream::connect(at).unwrap();
    tcp.set_read_timeout(Some(READ_LIMIT)).unwrap();
    rustls::StreamOwned::new(conn, tcp)
}

const READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(20);
const SHORT: std::time::Duration = std::time::Duration::from_millis(300);

/// Reads until the peer ends the connection. Panics if the read limit ends first.
fn read_to_close(mut stream: impl std::io::Read) -> Vec<u8> {
    let mut all = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return all,
            Ok(n) => all.extend_from_slice(&buf[..n]),
            Err(e) => {
                use std::io::ErrorKind::{TimedOut, WouldBlock};
                assert!(
                    !matches!(e.kind(), TimedOut | WouldBlock),
                    "the server kept the connection open"
                );
                return all;
            }
        }
    }
}

fn limited_server(pki: &Pki, options: ServeOptions) -> SocketAddr {
    let (shared, _, _) = courier_server();
    let (l, at) = listen();
    let tls = tls_config(&pki.chain, &pki.key).unwrap();
    tokio::spawn(serve_with(l, tls, Arc::new(shared), options));
    at
}

async fn consent_works(pki: &Pki, at: SocketAddr) -> bool {
    let r = ask(config(pki, at), vec![NetRequest::Consent { name: name() }]).await;
    matches!(r[0], Ok(NetResponse::Consent(_)))
}

/// Review finding: connections without a complete request used up the file descriptors. The
/// server ends a connection that sends no TLS handshake, no request header, or only a part of
/// one. With a limit of 3 connections, 3 such connections do not block a gateway afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_requests_do_not_hold_connections() {
    use std::io::Write;
    let p = pki(NAME);
    let options = ServeOptions {
        tls_handshake_timeout: SHORT,
        first_request_timeout: SHORT,
        header_timeout: SHORT,
        max_connections: 3,
        ..ServeOptions::default()
    };
    let at = limited_server(&p, options);
    let pki_ca = p.ca.clone();
    let closed = tokio::task::spawn_blocking(move || {
        let p = Pki {
            ca: pki_ca,
            chain: Vec::new(),
            key: Vec::new(),
        };
        // No TLS handshake.
        let silent = std::net::TcpStream::connect(at).unwrap();
        silent.set_read_timeout(Some(READ_LIMIT)).unwrap();
        // TLS handshake and no request.
        let mut idle = tls_client(&p, at);
        idle.flush().unwrap();
        // A part of a request header.
        let mut partial = tls_client(&p, at);
        partial
            .write_all(b"GET /.well-known/courier HTTP/1.1\r\nHost: iot")
            .unwrap();
        partial.flush().unwrap();
        let a = read_to_close(&silent);
        let b = read_to_close(&mut idle);
        let c = read_to_close(&mut partial);
        (a, b, c)
    })
    .await
    .unwrap();
    // No connection got a successful answer.
    for answer in [&closed.0, &closed.1, &closed.2] {
        assert!(!answer.starts_with(b"HTTP/1.1 200"), "{answer:?}");
    }
    assert!(consent_works(&p, at).await);
}

/// A request whose body does not arrive gets 408 after the request time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_body_gets_408() {
    use std::io::Write;
    let p = pki(NAME);
    let options = ServeOptions {
        request_timeout: SHORT,
        ..ServeOptions::default()
    };
    let at = limited_server(&p, options);
    let ca = p.ca.clone();
    let answer = tokio::task::spawn_blocking(move || {
        let p = Pki {
            ca,
            chain: Vec::new(),
            key: Vec::new(),
        };
        let mut c = tls_client(&p, at);
        let head = "POST /.well-known/courier/sync HTTP/1.1\r\nHost: iot.example.com\r\n\
                    Content-Type: application/cbor\r\nContent-Length: 100\r\n\
                    Connection: close\r\n\r\n0123456789";
        c.write_all(head.as_bytes()).unwrap();
        c.flush().unwrap();
        read_to_close(&mut c)
    })
    .await
    .unwrap();
    assert!(
        answer.starts_with(b"HTTP/1.1 408"),
        "{:?}",
        String::from_utf8_lossy(&answer)
    );
}

/// A connection without traffic ends after the idle time, also after a complete request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_connection_ends() {
    use std::io::Write;
    let p = pki(NAME);
    let options = ServeOptions {
        idle_timeout: SHORT,
        ..ServeOptions::default()
    };
    let at = limited_server(&p, options);
    let ca = p.ca.clone();
    let answer = tokio::task::spawn_blocking(move || {
        let p = Pki {
            ca,
            chain: Vec::new(),
            key: Vec::new(),
        };
        let mut c = tls_client(&p, at);
        let head = "GET /.well-known/courier HTTP/1.1\r\nHost: iot.example.com\r\n\r\n";
        c.write_all(head.as_bytes()).unwrap();
        c.flush().unwrap();
        read_to_close(&mut c)
    })
    .await
    .unwrap();
    assert!(
        answer.starts_with(b"HTTP/1.1 200"),
        "{:?}",
        String::from_utf8_lossy(&answer)
    );
}

/// The limits per source prefix and in total. A refused connection gets no TLS handshake. A
/// closed connection frees its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_limits() {
    let p = pki(NAME);
    for options in [
        ServeOptions {
            max_connections_per_prefix: 2,
            ..ServeOptions::default()
        },
        ServeOptions {
            max_connections: 2,
            ..ServeOptions::default()
        },
    ] {
        let at = limited_server(&p, options);
        // Two connections that do nothing. The handshake time of 10 s does not end in this test.
        let held: Vec<_> = (0..2)
            .map(|_| std::net::TcpStream::connect(at).unwrap())
            .collect();
        // The server counts each connection in a task of its own, so it needs a moment.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let mut refused = 0;
        for _ in 0..3 {
            refused += !consent_works(&p, at).await as u32;
        }
        assert_eq!(refused, 3);
        drop(held);
        // The server sees the end of the two connections after a moment.
        let mut ok = false;
        for _ in 0..200 {
            ok = consent_works(&p, at).await;
            if ok {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(ok, "the places were not freed");
    }
}

/// Review finding: the consent and blob resources waited for the lock of the server.
#[test]
fn consent_and_blobs_do_not_wait_for_a_sync() {
    let (shared, blob, id) = courier_server();
    let shared = Arc::new(shared);
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let holder = {
        let shared = shared.clone();
        std::thread::spawn(move || {
            shared.with(|_, _, _| {
                locked_tx.send(()).unwrap();
                done_rx.recv().unwrap();
            });
        })
    };
    locked_rx.recv().unwrap();
    // The lock is held. These calls return.
    assert!(shared.consent().blobs);
    assert_eq!(
        courier_core::blob::blob_id(&shared.blob_map(&id).unwrap()),
        id
    );
    let (size, part) = shared.blob_data(&id, 4096, 8192).unwrap();
    assert_eq!((size, part.as_slice()), (blob.len(), &blob[4096..8192]));
    assert!(shared.blob_map(&[0; 16]).is_none());
    done_tx.send(()).unwrap();
    holder.join().unwrap();
    // The copies follow the server.
    let second = shared.with(|s, _, _| s.add_blob(vec![7; 5000]).unwrap().id);
    assert!(shared.blob_map(&second).is_some());
    assert!(shared.with(|s, _, _| s.remove_blob(&id)));
    assert!(shared.blob_map(&id).is_none());
    assert!(shared.blob_data(&id, 0, 10).is_none());
}

/// A panic under the lock does not stop the server. It loads its state from the store.
#[test]
fn the_server_continues_after_a_panic_under_the_lock() {
    let mut cred_r = vec![0; CRED_MAX];
    let static_key = StaticKey::generate(&mut OsRng);
    let n = static_key.ccs(NAME, &[1], &mut cred_r).unwrap();
    cred_r.truncate(n);
    let loads = Arc::new(AtomicUsize::new(0));
    let store = CountingStore(MemoryStore::new(), loads.clone());
    let identity = Identity { static_key, cred_r };
    let server = Server::open(Config::new(name()), identity, OsRng, store).unwrap();
    let shared = Arc::new(Shared::new(server, NoApp));
    assert_eq!(loads.load(SeqCst), 1);
    let mut cred = vec![0; CRED_MAX];
    let key = StaticKey::generate(&mut OsRng);
    let n = key.ccs("device", &[7; 8], &mut cred).unwrap();
    cred.truncate(n);
    let device = shared.with(|s, _, _| s.add_device(&cred)).unwrap();
    let s2 = shared.clone();
    let r = std::thread::spawn(move || {
        s2.with(|_, _, _| panic!("test panic under the lock"));
    })
    .join();
    assert!(r.is_err());
    shared.tick();
    assert_eq!(loads.load(SeqCst), 2, "the memory is not used any more");
    shared.with(|s, _, _| s.device_status(&device)).unwrap();
    let source: IpAddr = "192.0.2.1".parse().unwrap();
    let body = SyncRequest {
        sightings: Vec::new(),
        uplinks: Vec::new(),
        downlink_budget: None,
        carry_time: None,
    }
    .encode()
    .unwrap();
    assert!(matches!(shared.sync(source, &body), SyncReply::Ok(_)));
}

struct CountingStore(MemoryStore, Arc<AtomicUsize>);

impl Store for CountingStore {
    type Tx = ();
    fn load(&mut self) -> Result<Vec<(Key, Value)>, StoreError> {
        self.1.fetch_add(1, SeqCst);
        self.0.load()
    }
    fn is_current(&mut self) -> Result<bool, StoreError> {
        Ok(true)
    }
    fn commit(&mut self, ops: &[Op]) -> Result<(), StoreError> {
        self.0.commit(ops)
    }
    fn transact<T>(&mut self, body: &mut Body<'_, (), T>) -> Result<T, StoreError> {
        self.0.transact(body)
    }
}
