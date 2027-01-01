//! HTTPS client of a gateway.

use crate::{CONSENT_MAX, MEDIA_TYPE_CBOR, PORT, SYNC_RESPONSE_MAX};
use courier_core::consts::{
    BLOB_BLOCK, BLOB_HASH_LEN, BLOB_MAX, WAIT_TIME, WELL_KNOWN_BLOB_PREFIX_TBD,
    WELL_KNOWN_PATH_TBD, WELL_KNOWN_SYNC_PATH_TBD, WELL_KNOWN_WAIT_PATH_TBD,
};
use courier_gateway::{addr, Consent, NetError, NetRequest, NetResponse, NetResult, RequestId};
use courier_gateway::{ServerName, SyncResponse, Transport};
use reqwest::header::{ACCEPT, CONTENT_RANGE, CONTENT_TYPE, RANGE, RETRY_AFTER};
use reqwest::{Client, Response, StatusCode};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Time for a wait request. The gateway machine ends it 5 s later.
const WAIT_REQUEST_TIMEOUT: Duration = Duration::from_secs(WAIT_TIME.as_secs() + 15);
/// The client resolves a name again after this time.
const RESOLUTION_LIFETIME: Duration = Duration::from_secs(300);
/// Names with an open client.
const CLIENTS_MAX: usize = 64;

/// Settings of the operator. Start with `ClientConfig::default()`. Later versions can have more
/// fields.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct ClientConfig {
    /// Same value as `courier_gateway::Config::allow_private_addresses`.
    pub allow_private_addresses: bool,
    /// Names of servers in the own network. For them the address filter also accepts private ranges
    /// and the prefixes of the own interfaces (`addr::select_in_own_network`), and every address that
    /// `hosts` has for the name. For every other name the filter does not change, so a strange
    /// device causes no connection into the own network.
    pub allow_private_for: Vec<ServerName>,
    /// Trust anchors in place of the trust store of the platform, for a private deployment.
    pub roots: Option<Vec<reqwest::Certificate>>,
    /// Addresses of names that the client does not resolve with DNS. The address filter applies
    /// to them, too.
    pub hosts: HashMap<String, SocketAddr>,
}

struct Entry {
    client: Client,
    since: Instant,
}

struct Shared {
    config: ClientConfig,
    clients: Mutex<HashMap<ServerName, Entry>>,
}

/// Transport of a gateway. Every request runs in a task of the runtime. The results arrive at
/// the receiver of [`HttpsTransport::new`].
pub struct HttpsTransport {
    shared: Arc<Shared>,
    results: mpsc::UnboundedSender<(RequestId, NetResult)>,
    /// Running wait requests.
    waits: HashMap<RequestId, AbortHandle>,
}

impl HttpsTransport {
    /// Call it inside a tokio runtime.
    pub fn new(config: ClientConfig) -> (Self, mpsc::UnboundedReceiver<(RequestId, NetResult)>) {
        let (results, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            config,
            clients: Mutex::default(),
        });
        let waits = HashMap::new();
        (
            HttpsTransport {
                shared,
                results,
                waits,
            },
            rx,
        )
    }
}

impl Transport for HttpsTransport {
    fn start(&mut self, id: RequestId, request: NetRequest) {
        let (shared, results) = (self.shared.clone(), self.results.clone());
        let waits = matches!(request, NetRequest::Wait { .. });
        let task = tokio::spawn(async move {
            let result = shared.run(request).await;
            // The receiver is gone only when the gateway stops.
            let _ = results.send((id, result));
        });
        if waits {
            self.waits.retain(|_, t| !t.is_finished());
            self.waits.insert(id, task.abort_handle());
        }
    }

    fn cancel(&mut self, id: RequestId) {
        // The server sees the end of the stream, or of the connection with HTTP/1.1.
        if let Some(task) = self.waits.remove(&id) {
            task.abort();
        }
    }
}

/// Builds the HTTP client with the rules of Section 6: TLS 1.3 only, no redirects, no cookies,
/// no client certificate, no early data. `resolved` pins `name` to addresses that passed the
/// address filter, so no second resolution happens.
pub fn build(
    name: &str,
    resolved: &[SocketAddr],
    roots: Option<&[reqwest::Certificate]>,
) -> Result<Client, reqwest::Error> {
    let b = Client::builder()
        .tls_version_min(reqwest::tls::Version::TLS_1_3)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .resolve_to_addrs(name, resolved);
    match roots {
        Some(r) => b.tls_certs_only(r.iter().cloned()),
        None => b,
    }
    .build()
}

/// Prefixes of the own interfaces (Section 6.1, step 2).
fn own_prefixes() -> std::io::Result<Vec<(IpAddr, u8)>> {
    let all = if_addrs::get_if_addrs()?;
    Ok(all
        .into_iter()
        .map(|i| match i.addr {
            if_addrs::IfAddr::V4(a) => (IpAddr::V4(a.ip), a.prefixlen),
            if_addrs::IfAddr::V6(a) => (IpAddr::V6(a.ip), a.prefixlen),
        })
        .collect())
}

/// True if the host has an address that a route to the Internet can use. The check sends
/// nothing. A gateway polls it for `courier_gateway::Event::Online`.
pub fn has_internet_access() -> bool {
    own_prefixes().is_ok_and(|own| !no_internet_access(&own))
}

/// The host has no interface address through which a server on the Internet can be reached:
/// only loopback and link-local addresses, or none. A failed request then says nothing about
/// the server name, and the gateway must not count it as a failed consent check (Section 6.1).
fn no_internet_access(own: &[(IpAddr, u8)]) -> bool {
    let routable = |a: &IpAddr| match a.to_canonical() {
        IpAddr::V4(a) => !(a.is_loopback() || a.is_link_local() || a.is_unspecified()),
        IpAddr::V6(a) => {
            !(a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xffc0) == 0xfe80)
        }
    };
    !own.iter().any(|(a, _)| routable(a))
}

/// The address filter with the settings of the operator (Section 6.1, step 2).
fn filter(
    c: &ClientConfig,
    name: &ServerName,
    resolved: Vec<IpAddr>,
    own: &[(IpAddr, u8)],
) -> Vec<IpAddr> {
    let permitted = c.allow_private_for.contains(name);
    if c.allow_private_addresses || (permitted && c.hosts.contains_key(name.as_str())) {
        addr::select(resolved, own, true)
    } else if permitted {
        addr::select_in_own_network(resolved, own)
    } else {
        addr::select(resolved, own, false)
    }
}

impl Shared {
    fn clients(&self) -> std::sync::MutexGuard<'_, HashMap<ServerName, Entry>> {
        self.clients.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Steps 1 and 2 of Section 6.1. Step 3 is part of the connection.
    async fn addresses(&self, name: &ServerName) -> Result<Vec<SocketAddr>, NetError> {
        // Without the list of interfaces the filter is not complete. The check fails then.
        let own = own_prefixes().map_err(|_| NetError::Connect)?;
        let (resolved, port) = match self.config.hosts.get(name.as_str()) {
            Some(a) => (vec![a.ip()], a.port()),
            None => {
                if no_internet_access(&own) {
                    return Err(NetError::Offline);
                }
                let found = tokio::net::lookup_host((name.as_str(), PORT)).await;
                let found = found.map_err(|_| NetError::Connect)?;
                (found.map(|a| a.ip()).collect(), PORT)
            }
        };
        let allowed = filter(&self.config, name, resolved, &own);
        if allowed.is_empty() {
            log::warn!("{}: no address passed the address filter", name.as_str());
            return Err(NetError::Connect);
        }
        Ok(allowed.iter().map(|a| SocketAddr::new(*a, port)).collect())
    }

    async fn client(&self, name: &ServerName) -> Result<Client, NetError> {
        if let Some(e) = self.clients().get(name) {
            if e.since.elapsed() < RESOLUTION_LIFETIME {
                return Ok(e.client.clone());
            }
        }
        let resolved = self.addresses(name).await?;
        let client = build(name.as_str(), &resolved, self.config.roots.as_deref())
            .map_err(|_| NetError::Connect)?;
        let mut all = self.clients();
        if all.len() >= CLIENTS_MAX {
            let oldest = all.iter().min_by_key(|(_, e)| e.since);
            if let Some(name) = oldest.map(|(n, _)| n.clone()) {
                all.remove(&name);
            }
        }
        let entry = Entry {
            client: client.clone(),
            since: Instant::now(),
        };
        all.insert(name.clone(), entry);
        Ok(client)
    }

    async fn run(&self, request: NetRequest) -> NetResult {
        let name = match &request {
            NetRequest::Consent { name }
            | NetRequest::Sync { name, .. }
            | NetRequest::Wait { name, .. }
            | NetRequest::BlobMap { name, .. }
            | NetRequest::BlobData { name, .. } => name.clone(),
        };
        let client = self.client(&name).await?;
        let result = send(&client, &name, request).await;
        if result == Err(NetError::Connect) {
            // The next request resolves the name again.
            self.clients().remove(&name);
        }
        result
    }
}

fn url(name: &ServerName, path: &str) -> String {
    format!("https://{}{path}", name.as_str())
}

fn blob_path(id: &[u8; 16], part: &str) -> String {
    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    format!("{WELL_KNOWN_BLOB_PREFIX_TBD}{id}/{part}")
}

/// A failure of the connection means that no request left the gateway.
fn failure(e: reqwest::Error) -> NetError {
    log::debug!("request failed: {e}");
    if e.is_connect() {
        NetError::Connect
    } else {
        NetError::Failed
    }
}

async fn send(client: &Client, name: &ServerName, request: NetRequest) -> NetResult {
    match request {
        NetRequest::Consent { .. } => {
            let r = client
                .get(url(name, WELL_KNOWN_PATH_TBD))
                .header(ACCEPT, MEDIA_TYPE_CBOR);
            let r = r.send().await.map_err(failure)?;
            if r.status().is_redirection() {
                return Err(NetError::Connect);
            }
            let body = cbor(r, CONSENT_MAX).await?;
            let consent = Consent::decode(&body).map_err(|_| NetError::Failed)?;
            Ok(NetResponse::Consent(consent))
        }
        NetRequest::Sync { body, .. } => {
            let body = body.encode().map_err(|_| NetError::Failed)?;
            let r = client
                .post(url(name, WELL_KNOWN_SYNC_PATH_TBD))
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(ACCEPT, MEDIA_TYPE_CBOR)
                .body(body);
            let r = r.send().await.map_err(failure)?;
            let body = cbor(r, SYNC_RESPONSE_MAX).await?;
            let sync = SyncResponse::decode(&body).map_err(|_| NetError::Failed)?;
            Ok(NetResponse::Sync(sync))
        }
        NetRequest::Wait { body, .. } => {
            let body = body.encode().map_err(|_| NetError::Failed)?;
            let r = client
                .post(url(name, WELL_KNOWN_WAIT_PATH_TBD))
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(ACCEPT, MEDIA_TYPE_CBOR)
                .timeout(WAIT_REQUEST_TIMEOUT)
                .body(body);
            let r = r.send().await.map_err(failure)?;
            if r.status() == StatusCode::NO_CONTENT {
                return Ok(NetResponse::Sync(SyncResponse::default()));
            }
            let body = cbor(r, SYNC_RESPONSE_MAX).await?;
            let answer = SyncResponse::decode(&body).map_err(|_| NetError::Failed)?;
            Ok(NetResponse::Sync(answer))
        }
        NetRequest::BlobMap { blob_id, .. } => {
            let r = client.get(url(name, &blob_path(&blob_id, "map")));
            let r = expect_ok(r.send().await.map_err(failure)?)?;
            let most = (BLOB_MAX / BLOB_BLOCK) as usize * BLOB_HASH_LEN;
            Ok(NetResponse::Blob(read(r, most).await?))
        }
        NetRequest::BlobData {
            blob_id,
            offset,
            len,
            ..
        } => {
            let end = offset
                .checked_add(len)
                .filter(|e| len > 0 && *e <= BLOB_MAX)
                .ok_or(NetError::Failed)?;
            let r = client
                .get(url(name, &blob_path(&blob_id, "data")))
                .header(RANGE, format!("bytes={offset}-{}", end - 1));
            let r = expect_ok(r.send().await.map_err(failure)?)?;
            if r.status() == StatusCode::PARTIAL_CONTENT {
                let start = format!("bytes {offset}-");
                let range = r.headers().get(CONTENT_RANGE).and_then(|v| v.to_str().ok());
                if !range.is_some_and(|v| v.starts_with(&start)) {
                    return Err(NetError::Failed);
                }
                return Ok(NetResponse::Blob(read(r, len as usize).await?));
            }
            // A server can ignore the range (RFC 9110, Section 14.2).
            let all = read(r, BLOB_MAX as usize).await?;
            let part = all.get(offset as usize..all.len().min(end as usize));
            Ok(NetResponse::Blob(part.ok_or(NetError::Failed)?.to_vec()))
        }
    }
}

/// Maps the status (Section 6.4).
fn expect_ok(r: Response) -> Result<Response, NetError> {
    match r.status() {
        StatusCode::OK | StatusCode::PARTIAL_CONTENT => Ok(r),
        StatusCode::BAD_REQUEST => Err(NetError::Rejected),
        StatusCode::PAYLOAD_TOO_LARGE => Err(NetError::TooLarge),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
            // The form with a date needs a correct clock. The gateway uses its own times then.
            let v = r.headers().get(RETRY_AFTER).and_then(|v| v.to_str().ok());
            Err(NetError::Overloaded {
                retry_after_s: v.and_then(|v| v.trim().parse().ok()),
            })
        }
        _ => Err(NetError::Failed),
    }
}

async fn cbor(r: Response, max: usize) -> Result<Vec<u8>, NetError> {
    let r = expect_ok(r)?;
    let ty = r.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let ty = ty.and_then(|t| t.split(';').next()).map(str::trim);
    if !ty.is_some_and(|t| t.eq_ignore_ascii_case(MEDIA_TYPE_CBOR)) {
        return Err(NetError::Failed);
    }
    read(r, max).await
}

/// Reads a body of at most `max` bytes.
async fn read(mut r: Response, max: usize) -> Result<Vec<u8>, NetError> {
    let mut out = Vec::new();
    while let Some(part) = r.chunk().await.map_err(|_| NetError::Failed)? {
        if part.len() > max - out.len() {
            return Err(NetError::Failed);
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_in_the_own_network() {
        let name = |n| ServerName::new(n).unwrap();
        let address = |a: &str| vec![a.parse::<IpAddr>().unwrap()];
        let mut c = ClientConfig {
            allow_private_for: vec![name("a.example.com"), name("b.example.com")],
            ..Default::default()
        };
        let at = SocketAddr::from(([127, 0, 0, 1], 443));
        c.hosts = [("b.example.com".into(), at), ("c.example.com".into(), at)].into();
        for (n, a, passes) in [
            ("a.example.com", "10.0.0.5", true),
            ("a.example.com", "127.0.0.1", false),
            ("a.example.com", "169.254.169.254", false),
            // The operator gave the address of this name.
            ("b.example.com", "127.0.0.1", true),
            // An address without the permission.
            ("c.example.com", "127.0.0.1", false),
            ("d.example.com", "10.0.0.5", false),
        ] {
            let out = filter(&c, &name(n), address(a), &[]);
            assert_eq!(!out.is_empty(), passes, "{n} {a}");
        }
        c.allow_private_addresses = true;
        assert!(!filter(&c, &name("d.example.com"), address("127.0.0.1"), &[]).is_empty());
    }

    /// Review finding: the adapter never reported `Offline`, so an outage counted as failed
    /// consent checks of valid names.
    #[test]
    fn host_without_a_routable_address_is_offline() {
        let own = |list: &[&str]| -> Vec<(IpAddr, u8)> {
            list.iter().map(|a| (a.parse().unwrap(), 64)).collect()
        };
        assert!(no_internet_access(&own(&[])));
        assert!(no_internet_access(&own(&["127.0.0.1", "::1"])));
        assert!(no_internet_access(&own(&[
            "127.0.0.1",
            "169.254.7.7",
            "fe80::1",
            "febf::1",
            "::ffff:127.0.0.1",
        ])));
        assert!(!no_internet_access(&own(&["127.0.0.1", "192.168.1.20"])));
        assert!(!no_internet_access(&own(&["fe80::1", "2001:db8::5"])));
        assert!(!no_internet_access(&own(&["fec0::1"])));
        assert!(!no_internet_access(&own(&["10.0.0.1"])));
    }
}
