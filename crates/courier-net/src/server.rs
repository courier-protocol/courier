//! HTTPS front end of a server.

use crate::{MEDIA_TYPE_BLOB, MEDIA_TYPE_CBOR};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State};
use axum::http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_RANGE, CONTENT_TYPE, RANGE, RETRY_AFTER,
};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use courier_core::consts::{WELL_KNOWN_PATH_TBD, WELL_KNOWN_SYNC_PATH_TBD};
use courier_core::sync::Consent;
use courier_core::Instant;
use courier_server::store::Store;
use courier_server::{Application, Server, SourcePrefix, SyncReply};
use rand_core::{CryptoRng, RngCore};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// The parts of a Courier server that HTTP requests reach.
pub trait Service: Send + Sync + 'static {
    fn consent(&self) -> Consent;
    fn sync(&self, source: IpAddr, body: &[u8]) -> SyncReply;
    /// Largest sync body in bytes. The HTTP layer reads no more.
    fn sync_body_max(&self) -> usize;
    fn blob_map(&self, id: &[u8; 16]) -> Option<Vec<u8>>;
    /// Total size and the bytes from `start` to `end`, limited to the size.
    fn blob_data(&self, id: &[u8; 16], start: usize, end: usize) -> Option<(usize, Vec<u8>)>;
}

/// A panic happened while the server was locked. Its state in memory can be half changed.
/// The program has to stop and start the server again from its store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the server stopped after a panic; restart it from its store")]
pub struct Stopped;

/// One blob outside the lock of the server.
struct CachedBlob {
    map: Vec<u8>,
    data: Vec<u8>,
}

/// What the consent and blob resources need. These requests do not wait for a running sync.
struct Public {
    consent: Consent,
    blobs: HashMap<[u8; 16], Arc<CachedBlob>>,
}

impl Public {
    /// Takes over the consent and the set of blobs. A blob is copied once.
    fn follow<R: RngCore + CryptoRng, S: Store>(&mut self, server: &Server<R, S>) {
        self.consent = server.consent();
        let offered: HashSet<[u8; 16]> = server.blob_ids().collect();
        self.blobs.retain(|id, _| offered.contains(id));
        for id in offered {
            if self.blobs.contains_key(&id) {
                continue;
            }
            if let (Some(map), Some(data)) = (server.blob_map(&id), server.blob_data(&id)) {
                let blob = CachedBlob {
                    map: map.to_vec(),
                    data: data.to_vec(),
                };
                self.blobs.insert(id, Arc::new(blob));
            }
        }
    }
}

type Locked<'a, R, S, A> = MutexGuard<'a, (Server<R, S>, A)>;

/// A server and its application behind one lock, with the clock of the server.
///
/// A sync holds the lock while it runs handshakes and writes to the store. The consent and
/// the blobs are copies outside this lock, so these requests never wait for a sync. The copy
/// of a blob doubles its memory. Add and remove blobs through [`Shared::with`].
pub struct Shared<R: RngCore + CryptoRng, S: Store, A> {
    inner: Mutex<(Server<R, S>, A)>,
    public: RwLock<Public>,
    started: std::time::Instant,
    epoch_ms: u64,
}

impl<R: RngCore + CryptoRng, S: Store, A: Application> Shared<R, S, A> {
    pub fn new(server: Server<R, S>, app: A) -> Self {
        // The clock of the server continues after a restart, because the store has times.
        let epoch = SystemTime::now().duration_since(UNIX_EPOCH);
        let mut public = Public {
            consent: server.consent(),
            blobs: HashMap::new(),
        };
        public.follow(&server);
        Shared {
            inner: Mutex::new((server, app)),
            public: RwLock::new(public),
            started: std::time::Instant::now(),
            epoch_ms: epoch.map_or(0, |d| d.as_millis() as u64),
        }
    }

    pub fn now(&self) -> Instant {
        Instant::from_millis(self.epoch_ms + self.started.elapsed().as_millis() as u64)
    }

    /// Access for the operator and the application. Afterwards the copies outside the lock
    /// follow the settings and the blobs of the server.
    pub fn with<T>(
        &self,
        f: impl FnOnce(&mut Server<R, S>, &mut A, Instant) -> T,
    ) -> Result<T, Stopped> {
        let mut guard = self.lock()?;
        let (server, app) = &mut *guard;
        let out = f(server, app, self.now());
        let mut public = self.public.write().unwrap_or_else(PoisonError::into_inner);
        public.follow(server);
        Ok(out)
    }

    /// Runs the timers of the server. Call it again after the returned time.
    pub fn tick(&self) -> Result<Duration, Stopped> {
        let mut guard = self.lock()?;
        let (s, app) = &mut *guard;
        let now = self.now();
        s.tick(now, app);
        let next = s.next_deadline().map(|t| t.since(now).as_millis());
        Ok(Duration::from_millis(
            next.unwrap_or(60_000).clamp(1000, 60_000),
        ))
    }

    /// `true` after a panic under the lock. All later calls fail with [`Stopped`].
    pub fn is_stopped(&self) -> bool {
        self.inner.is_poisoned()
    }

    /// A poisoned lock is never opened again: the state behind it can be half changed.
    fn lock(&self) -> Result<Locked<'_, R, S, A>, Stopped> {
        self.inner.lock().map_err(|_| Stopped)
    }

    fn blob(&self, id: &[u8; 16]) -> Option<Arc<CachedBlob>> {
        let public = self.public.read().unwrap_or_else(PoisonError::into_inner);
        public.blobs.get(id).cloned()
    }
}

impl<R, S, A> Service for Shared<R, S, A>
where
    R: RngCore + CryptoRng + Send + 'static,
    S: Store + Send + 'static,
    A: Application + Send + 'static,
{
    fn consent(&self) -> Consent {
        let public = self.public.read().unwrap_or_else(PoisonError::into_inner);
        public.consent.clone()
    }
    fn sync(&self, source: IpAddr, body: &[u8]) -> SyncReply {
        let Ok(mut guard) = self.lock() else {
            log::error!("sync refused: the server stopped after a panic");
            return SyncReply::Overloaded { retry_after_s: 60 };
        };
        let (server, app) = &mut *guard;
        server.sync(self.now(), source, body, app)
    }
    fn sync_body_max(&self) -> usize {
        let limit = self
            .lock()
            .map_or(0, |g| g.0.config().limits.sync_body_bytes);
        limit.max(courier_core::consts::SYNC_BODY_MIN_ACCEPTED)
    }
    fn blob_map(&self, id: &[u8; 16]) -> Option<Vec<u8>> {
        Some(self.blob(id)?.map.clone())
    }
    fn blob_data(&self, id: &[u8; 16], start: usize, end: usize) -> Option<(usize, Vec<u8>)> {
        let blob = self.blob(id)?;
        let all = &blob.data;
        let part = all.get(start..end.min(all.len())).unwrap_or_default();
        Some((all.len(), part.to_vec()))
    }
}

/// HTTP status of a sync reply (Section 6.4).
pub fn status(reply: &SyncReply) -> StatusCode {
    match reply {
        SyncReply::Ok(_) => StatusCode::OK,
        SyncReply::Rejected => StatusCode::BAD_REQUEST,
        SyncReply::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        SyncReply::Overloaded { .. } => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// The resources below `/.well-known/courier`. Serve the router with the address of the peer:
/// `into_make_service_with_connect_info::<SocketAddr>()`. Behind a reverse proxy this is the
/// address of the proxy, and the limits per source then apply to all gateways together.
/// [`serve`] adds the time limits; a program that serves the router itself has to set its own.
pub fn router<S: Service>(service: Arc<S>) -> Router {
    let limit = DefaultBodyLimit::max(service.sync_body_max());
    Router::new()
        .route(WELL_KNOWN_PATH_TBD, get(consent::<S>))
        .route(WELL_KNOWN_SYNC_PATH_TBD, post(sync::<S>).layer(limit))
        .route("/.well-known/courier/blob/{id}/map", get(map::<S>))
        .route("/.well-known/courier/blob/{id}/data", get(data::<S>))
        .with_state(service)
}

/// Time and connection limits of [`serve`]. Without them one host can hold connections open
/// until the process has no file descriptor left.
#[derive(Clone, Copy, Debug)]
pub struct ServeOptions {
    /// Time for the TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// Time from the end of the TLS handshake to the first complete request header.
    pub first_request_timeout: Duration,
    /// Time for one HTTP/1.1 request header, also on a connection that waits for its next
    /// request.
    pub header_timeout: Duration,
    /// Time for the body of one request and for its processing. The answer is 408 after it.
    pub request_timeout: Duration,
    /// A connection ends after this time without a byte in either direction.
    pub idle_timeout: Duration,
    /// Open connections in total. Keep it below the file descriptor limit of the process.
    pub max_connections: usize,
    /// Open connections per source prefix (IPv4 /24, IPv6 /48).
    pub max_connections_per_prefix: usize,
    /// Concurrent requests on one HTTP/2 connection.
    pub max_concurrent_streams: u32,
}

impl Default for ServeOptions {
    fn default() -> Self {
        ServeOptions {
            tls_handshake_timeout: Duration::from_secs(10),
            first_request_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            max_connections: 512,
            max_connections_per_prefix: 32,
            max_concurrent_streams: 16,
        }
    }
}

/// TLS 1.3 only, no client certificate, no early data. The names in PEM form: certificate chain
/// and private key.
pub fn tls_config(chain_pem: &[u8], key_pem: &[u8]) -> Result<rustls::ServerConfig, TlsError> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let chain = CertificateDer::pem_slice_iter(chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsError::Pem)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| TlsError::Pem)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("the certificate or the key is no valid PEM file")]
    Pem,
    #[error(transparent)]
    Tls(#[from] rustls::Error),
}

/// Serves the router with TLS on a listener until the task ends, with the default limits.
pub async fn serve<S: Service>(
    listener: std::net::TcpListener,
    tls: rustls::ServerConfig,
    service: Arc<S>,
) -> std::io::Result<()> {
    serve_with(listener, tls, service, ServeOptions::default()).await
}

/// Serves the router with TLS on a listener until the task ends.
pub async fn serve_with<S: Service>(
    listener: std::net::TcpListener,
    tls: rustls::ServerConfig,
    service: Arc<S>,
    options: ServeOptions,
) -> std::io::Result<()> {
    use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
    listener.set_nonblocking(true)?;
    // The limits count a connection from the TCP accept, so the TLS handshake is inside them.
    let acceptor = RustlsAcceptor::new(RustlsConfig::from_config(Arc::new(tls)))
        .handshake_timeout(options.tls_handshake_timeout)
        .acceptor(Limiter::new(&options));
    let mut server = axum_server::from_tcp(listener)?
        .acceptor(acceptor)
        .first_request_timeout(options.first_request_timeout);
    let http = server.http_builder();
    http.http1().header_read_timeout(options.header_timeout);
    http.http2()
        .max_concurrent_streams(options.max_concurrent_streams)
        .keep_alive_interval(options.idle_timeout / 2)
        .keep_alive_timeout(options.idle_timeout / 2);
    let timeout = options.request_timeout;
    let limited = move |request: Request, next: Next| async move {
        match tokio::time::timeout(timeout, next.run(request)).await {
            Ok(response) => response,
            Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
        }
    };
    let app = router(service).layer(axum::middleware::from_fn(limited));
    server
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
}

#[derive(Default)]
struct Open {
    total: usize,
    by_prefix: HashMap<SourcePrefix, usize>,
}

/// Refuses connections above the limits and gives each accepted one an idle timer.
#[derive(Clone)]
struct Limiter {
    open: Arc<Mutex<Open>>,
    total: usize,
    per_prefix: usize,
    idle: Duration,
}

/// One counted connection. The count goes down when the stream is dropped.
struct Permit {
    open: Arc<Mutex<Open>>,
    prefix: SourcePrefix,
}

impl Limiter {
    fn new(options: &ServeOptions) -> Self {
        Limiter {
            open: Arc::default(),
            total: options.max_connections,
            per_prefix: options.max_connections_per_prefix,
            idle: options.idle_timeout,
        }
    }

    fn permit(&self, peer: IpAddr) -> Option<Permit> {
        let prefix = SourcePrefix::from(peer);
        // The critical sections only count, so a poisoned lock has consistent data.
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let n = open.by_prefix.get(&prefix).copied().unwrap_or(0);
        if open.total >= self.total || n >= self.per_prefix {
            return None;
        }
        open.total += 1;
        open.by_prefix.insert(prefix, n + 1);
        Some(Permit {
            open: self.open.clone(),
            prefix,
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.total = open.total.saturating_sub(1);
        match open.by_prefix.get_mut(&self.prefix) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                open.by_prefix.remove(&self.prefix);
            }
        }
    }
}

impl<S> axum_server::accept::Accept<TcpStream, S> for Limiter {
    type Stream = Limited<TcpStream>;
    type Service = S;
    type Future = std::future::Ready<std::io::Result<(Limited<TcpStream>, S)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let refused = || std::io::Error::other("connection limit reached");
        let permit = stream
            .peer_addr()
            .and_then(|peer| self.permit(peer.ip()).ok_or_else(refused));
        std::future::ready(permit.map(|permit| {
            let limited = Limited {
                inner: stream,
                idle: self.idle,
                timer: Box::pin(tokio::time::sleep(self.idle)),
                _permit: permit,
            };
            (limited, service)
        }))
    }
}

/// A stream that holds its place in the connection count and fails after `idle` without a
/// byte in either direction.
struct Limited<I> {
    inner: I,
    idle: Duration,
    timer: Pin<Box<tokio::time::Sleep>>,
    _permit: Permit,
}

impl<I> Limited<I> {
    fn progress<T>(
        &mut self,
        cx: &mut Context<'_>,
        r: Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>> {
        match r {
            Poll::Ready(r) => {
                let next = tokio::time::Instant::now() + self.idle;
                self.timer.as_mut().reset(next);
                Poll::Ready(r)
            }
            Poll::Pending if self.timer.as_mut().poll(cx).is_ready() => {
                Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for Limited<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.progress(cx, r)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for Limited<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.progress(cx, r)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn cbor(body: Result<Vec<u8>, impl Sized>) -> Response {
    match body {
        Ok(b) => ([(CONTENT_TYPE, MEDIA_TYPE_CBOR)], b).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn consent<S: Service>(State(s): State<Arc<S>>) -> Response {
    cbor(s.consent().encode())
}

async fn sync<S: Service>(
    State(s): State<Arc<S>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    // The handshakes and the store take time. The task runs outside the network threads.
    let reply = tokio::task::spawn_blocking(move || s.sync(peer.ip(), &body)).await;
    let Ok(reply) = reply else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let code = status(&reply);
    match reply {
        SyncReply::Ok(r) => cbor(r.encode()),
        SyncReply::Overloaded { retry_after_s } => {
            (code, [(RETRY_AFTER, retry_after_s.to_string())]).into_response()
        }
        _ => code.into_response(),
    }
}

/// 32 lowercase hexadecimal digits (Section 7.2).
fn blob_id(s: &str) -> Option<[u8; 16]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let b: &[u8; 32] = s.as_bytes().try_into().ok()?;
    let mut id = [0; 16];
    for (o, p) in id.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = digit(p[0])? << 4 | digit(p[1])?;
    }
    Some(id)
}

/// A single range `bytes=a-b` or `bytes=a-`: first byte, and the byte after the last one.
/// Other forms are ignored, which RFC 9110 permits. The reply then has the complete blob.
fn range(headers: &HeaderMap) -> Option<(usize, usize)> {
    let v = headers.get(RANGE)?.to_str().ok()?;
    let (a, b) = v.trim().strip_prefix("bytes=")?.split_once('-')?;
    let a: usize = a.parse().ok()?;
    let b = match b {
        "" => usize::MAX,
        b => b.parse::<usize>().ok()?.checked_add(1)?,
    };
    (a < b).then_some((a, b))
}

/// The representations never change.
const IMMUTABLE: &str = "public, max-age=31536000, immutable";

async fn map<S: Service>(State(s): State<Arc<S>>, Path(id): Path<String>) -> Response {
    match blob_id(&id).and_then(|id| s.blob_map(&id)) {
        Some(m) => {
            let h = [(CONTENT_TYPE, MEDIA_TYPE_BLOB), (CACHE_CONTROL, IMMUTABLE)];
            (h, m).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn data<S: Service>(
    State(s): State<Arc<S>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let range = range(&headers);
    let (start, end) = range.unwrap_or((0, usize::MAX));
    let Some((size, part)) = blob_id(&id).and_then(|id| s.blob_data(&id, start, end)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let h = [
        (CONTENT_TYPE, MEDIA_TYPE_BLOB),
        (CACHE_CONTROL, IMMUTABLE),
        (ACCEPT_RANGES, "bytes"),
    ];
    if range.is_none() {
        return (h, part).into_response();
    }
    if start >= size {
        let r = [(CONTENT_RANGE, format!("bytes */{size}"))];
        return (StatusCode::RANGE_NOT_SATISFIABLE, r).into_response();
    }
    let r = format!("bytes {start}-{}/{size}", start + part.len() - 1);
    let code = StatusCode::PARTIAL_CONTENT;
    (code, h, [(CONTENT_RANGE, r)], part).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes_of_section_6_4() {
        assert_eq!(status(&SyncReply::Ok(Default::default())), StatusCode::OK);
        assert_eq!(status(&SyncReply::Rejected).as_u16(), 400);
        assert_eq!(status(&SyncReply::TooLarge).as_u16(), 413);
        let busy = SyncReply::Overloaded { retry_after_s: 60 };
        assert_eq!(status(&busy).as_u16(), 503);
    }

    #[test]
    fn blob_ids_and_ranges() {
        let id = blob_id("000102030405060708090a0b0c0d0eff").unwrap();
        assert_eq!((id[1], id[15]), (1, 255));
        for bad in [
            "",
            "00",
            "000102030405060708090A0B0C0D0EFF",
            "000102030405060708090a0b0c0d0eff0",
            "zz0102030405060708090a0b0c0d0eff",
        ] {
            assert_eq!(blob_id(bad), None, "{bad}");
        }
        let r = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(RANGE, v.parse().unwrap());
            range(&h)
        };
        assert_eq!(r("bytes=0-4095"), Some((0, 4096)));
        assert_eq!(r("bytes=5-"), Some((5, usize::MAX)));
        for bad in [
            "bytes=5-4",
            "bytes=-5",
            "bytes=0-1,3-4",
            "items=0-1",
            "bytes=x-1",
        ] {
            assert_eq!(r(bad), None, "{bad}");
        }
        assert_eq!(r(&format!("bytes=0-{}", usize::MAX)), None);
    }
}
