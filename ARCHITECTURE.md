# Courier implementation: architecture

This document describes the Rust implementation of `spec.md` (protocol
version 1, revision of 2026-12-23). Section numbers without a document
name refer to `spec.md`. The edition of December 2026 gave `spec.md` the
layout of an RFC. It kept the section numbers and changed no rule.

The implementation is experimental and not reviewed. Sections 5.4, 8.3
and 8.4 define security mechanisms without cryptographic review
(`issues.md`, R-01).

## 1. Principles

1. Protocol logic does no I/O and reads no clock. A state machine takes an
   event and a time value. It returns actions or calls a driver interface.
   The simulator and the real adapters drive the same code.
2. The project writes no cryptographic primitive. EDHOC comes from
   `lakers`, OSCORE from `liboscore`, hashes and HKDF from RustCrypto.
3. Device-side crates are `no_std` and use no heap. They build for
   `thumbv7em-none-eabihf`.
4. All crates of the project forbid `unsafe` code
   (`[workspace.lints.rust] unsafe_code = "forbid"`). The one exception is
   `courier-zephyr`, the C interface. Its lint is `deny`, three modules
   allow it, and every block has a `SAFETY:` comment that clippy enforces.
5. Input from BLE and from the network is untrusted. Parsers have bounded
   sizes and return errors. They do not panic.
6. A gateway holds no key material (Section 2.2). `courier-gateway` does
   not depend on `courier-security`, `lakers` or `liboscore`.
   `cargo tree -p courier-gateway` shows this.
7. Open author decisions stay behind narrow interfaces (Section 6 of this
   document).

## 2. Crates

```
courier-core      no_std   constants, identifiers, frames, CoAP format, CBOR messages, traits
courier-security  no_std   key schedule, OSCORE contexts, EDHOC sessions, EDHOC over CoAP
courier-device    no_std   device state machine
courier-gateway   std      gateway state machine, Transport and BleCentral traits
courier-server    std      server state machine
courier-sim       std      simulator: world model, scenarios, attacks, seed sweep
courier-ble       std      adapter: BLE central with btleplug
courier-net       std      adapter: HTTPS client (reqwest) and HTTPS front end (axum)
courier-demo      std      programs: courier-setup, courier-server, courier-gateway
courier-firmware-example   no_std on the target: main loop with placeholders for the drivers
courier-suit      no_std   SUIT manifest processor of the firmware update profile, author tool (feature author)
courier-zephyr    no_std   C interface of the device stack for Zephyr applications
```

The repository `courier-zephyr`, the Courier library for Zephyr, is the
Zephyr module: the public C API, the ports of the driver traits (Bluetooth
host, NVS, CSPRNG), a shell for provisioning and samples. It builds the crate
`courier-zephyr` as a static library. The code that writes a firmware image to
its slot is in the Dovecave SDK (`dovecave-zephyr-sdk`). `docs/zephyr.md`
describes the design and the decisions of 2026-12-23.
`deploy/raspberry-pi/` has the gateway for the Raspberry Pi. `courier-demo` has
the default feature `server`; without it only `courier-gateway` is built, and
its dependency tree has no `courier-security`, `lakers` or `liboscore`.

Dependencies between the crates:

```
courier-core  <-- courier-security <-- courier-device
     ^                   ^
     |                   +------------ courier-server
     +-------------------------------- courier-gateway
courier-sim  --> device, gateway, server
courier-ble  --> gateway
courier-net  --> gateway (feature client), server (feature server)
courier-demo --> all crates above
courier-firmware-example --> device
courier-suit --> core
courier-device --> suit (feature suit)
courier-zephyr --> device, security, core, suit (feature fw-update)
```

`courier-device`, `courier-gateway` and `courier-server` do not depend on
each other. They share only `courier-core` and (device, server)
`courier-security`.

Tests. `cargo test --workspace` runs 485. The table has the numbers with all features:

| Crate | Tests |
|-------|-------|
| `courier-core` | 44 (32 unit tests, 7 CDDL tests, 5 tests with malformed input) |
| `courier-security` | 60 |
| `courier-device` | 139 (105 without features, 117 with `blob`, 129 with `fw-update`) |
| `courier-gateway` | 90 (85 without features) |
| `courier-server` | 78 (77 without features) |
| `courier-sim` | 3 unit tests, 23 scenarios, 13 attacks, 3 sweep tests with 32 random worlds |
| `courier-net` | 3 unit tests, 10 tests of the front end and the client, 8 of them with TLS connections on the loopback interface |
| `courier-ble` | 3 unit tests. The connection code ran with BlueZ 5.55 and a virtual controller on 2026-12-23. This test was removed. |
| `courier-demo` | 2 unit tests, 1 end-to-end test over HTTPS |
| `courier-suit` | 19 unit tests, 1 test of the vectors, 1 test of the author tool. |
| `courier-zephyr` | 4 with `fw-update`, 2 without: life cycle through the C interface with mock ports, body and path helpers, image storage. |

## 3. Shared interfaces

### 3.1 `courier-core`

| Module | Content |
|--------|---------|
| `consts` | All parameters of Section 9. Placeholders for unregistered values (Section 10): `PROFILE_S_UUID16_TBD`, `EDHOC_EXPORTER_LABEL_TBD1`, `WELL_KNOWN_PATH_TBD`. |
| `time` | `Instant` and `Duration` in milliseconds. |
| `ids` | `Eid`, `hint`, `eid`, `eid_hs`, `tag`, `msg_id`, `kid`, `req_hash`, `sha256`. |
| `adv` | `AdvFlags`, `Profile` (S, L), `AdvPayload`, `encode`, `parse`. |
| `frame` | `Frame` (MSG, CTRL, BLOB), `Segmenter`, `Reassembler<N>`, `max_frame_len`, `segment_count`. |
| `coap` | Message format of Section 5.1: `Message`, `Body`, `BodyBuilder`, `split`, `assemble`, option and code constants. |
| `cbor` | `ServerName`, `Info`, `CtlUp`, `CtlDown`, `HomeRecord`. No heap. |
| `sync` (feature `alloc`) | `Consent`, `SyncRequest`, `SyncResponse`, `WaitRequest`, `Near`, `Sighting`, `Uplink`, `Downlink`, `UpResult`, `BlobHint`. |
| `blob` | `block_hash`, `blob_id`, `unit_len`, `verify_block`. |
| `fw` (feature `fw-update`) | Messages of Appendix A: `FwOffer`, `FwControl`, `FwStatus`, `FetchArgs`. No SUIT processing. |
| `io` | Traits `Clock`, `Storage` (with `Area`, `StorageKey`), `BlePeripheral`, and `RngCore`, `CryptoRng` from `rand_core` 0.6. |

### 3.2 `courier-security`

```rust
// keys
ContextSet::from_prk_exporter(&[u8; 32]) -> Option<ContextSet>
ContextSet::{to_bytes, from_bytes, eid(n), kid(dir, index)}
enum Direction { Uplink = 1, Downlink = 2 }

// oscore: stateless, Partial IV 0, response without Partial IV
OscoreContext::derived(&ContextSet, Direction, index) -> OscoreContext
OscoreContext::base(&ContextSet, c_i, c_r) -> Result<OscoreContext, OscoreError>
ctx.protect_request(code, &Body, out) -> Result<usize, OscoreError>
ctx.unprotect_request(oscore_option, ciphertext, work, plain) -> Result<Plain, OscoreError>
ctx.protect_response(code, &Body, out) -> Result<usize, OscoreError>
ctx.unprotect_response(oscore_option, ciphertext, work, plain) -> Result<Plain, OscoreError>

// edhoc: method 3, suite 2; a failed message leaves the session unchanged
InitiatorSession::start(rng, c_i, message_1) -> Result<(InitiatorSession, usize), EdhocError>
session.process_message_2(rng, message_2, static_private, cred_i, send_by_value,
                          Accept::Pinned(&[cred_r]) | Accept::AnyByValue, message_3)
    -> Result<(Handshake, usize), EdhocError>      // rejects a C_R that has not 4 bytes
ResponderSession::start(rng, message_1, static_private, cred_r, send_by_value, c_r, message_2)
    -> Result<(ResponderSession, usize), EdhocError>
session.process_message_3(rng, message_3, lookup: FnOnce(IdCred) -> Option<cred_i>)
    -> Result<Handshake, EdhocError>
Handshake { keys: ContextSet, c_i, c_r, peer_cred }, Handshake::base_context()
InitiatorSession / ResponderSession: to_bytes, from_bytes (for storage)

// cred
StaticKey::{generate, from_private, private_bytes, ccs}, cred::parse(ccs) -> CredInfo

// transport: EDHOC over CoAP (RFC 9528 A.2, RFC 9668)
message_1_request, message_1_body, parse_message_1_body, message_2_response, message_2_body,
parse_message_2_body, control_body, combined_request, is_combined, split_combined,
canonical_bstr
```

The modules above are the lower level. They keep no state. The role crates
use the upper level, which enforces the rules of Sections 5.4, 5.5, 8.4
and 8.5:

```rust
// device: context sets of one binding, in 16 record identifiers from `base` (STORAGE_IDS)
DeviceContexts::{create, load, delete}(base, storage)
c.current(), pending(), previous() -> Option<SetId>, current_keys() -> Option<&ContextSet>
c.install_pending(&Handshake, storage) -> Result<SetId, _>, drop_pending(storage)
c.complete_handshake(now, &Message, work, plain, storage) -> Result<Plain, _>   // NEXT -> CUR
c.protect_request(UplinkClass, token, code, &Body, out, storage) -> Result<ProtectedUplink, _>
c.verify_response(set, index, &Message, work, plain, storage) -> Result<Plain, _>
c.receive_request(now, &Message, work, plain, out, storage)
    -> Result<Received { Execute { ticket, request } | Answer { len, conflict } | Discard }, _>
c.respond(&mut ticket, code, &Body, out, storage) -> Result<Responded { len, stored }, _>
c.can_protect(UplinkClass), uplink_expired(set, index), key_update_due(now), may_start_key_update()
c.expire(now, storage), next_deadline()

// server (feature `alloc`): context sets of one device. `persist` runs one transaction.
ServerContexts::{new, to_bytes, restore(state, processed)}
c.install_next(&Handshake, session_created, persist) -> Result<SetId, _>
c.receive_request(now, &Message, work, plain, out, persist)
    -> Result<Received { Process { ticket, request, activated } | Answer { len } | Pending | Discard }, _>
c.respond(&mut ticket, code, &Body, out) -> Result<usize, _>, processed(set, index)
c.protect_request(DownlinkKind, token, code, &Body, out, persist) -> Result<ProtectedDownlink, _>
c.verify_response(set, index, &Message, work, plain) -> Result<Plain, _>
c.abandon(set, index), open_requests(), key_sets(), set(Role)
c.accepted_uplinks() -> impl Iterator<Item = (SetId, u32)>, uplink_kid(set, index)
    // new indexes, stored responses, and processed indexes of the window without a response
c.expire(now) -> bool, next_deadline()

// ticket: the right to one response
verify_combined(&ResponderSession, rng, &Message, lookup, work, plain)
    -> Result<(Handshake, Plain, ResponseTicket), CombinedError>
ticket.{req_hash, origin, respond}

// index: rules of Section 8.4 as separate types; EidCounter for Section 3.3
EidCounter::{provision, restore, advance, n, operation_time}
```

What the upper level guarantees, also after a power loss at any write:

- An index is durable before the protected bytes leave the function. After
  a failed write no bytes are returned.
- The device records a request as processed before the caller sees its
  content. A copy gets the stored response or nothing.
- A missing or malformed record gives `Corrupt`. It never becomes a fresh
  state. The caller then calls `delete` and starts the recovery.
- One write of the role record changes CUR, NEXT and PREV together.

Obligations of the callers, which the security crate cannot enforce:

- `Storage::store` replaces a record atomically and returns after the data
  is durable.
- The caller stores the bytes of an uplink request and offers the same
  bytes every time (Section 4.5).
- The device calls `process_message_2` successfully once per handshake
  session. It calls `install_pending`, stores the combined request and then
  sends it (Section 8.3).
- The server uses `verify_combined`. It commits the handshake and the
  `req-hash` of the combined request in one transaction and answers copies
  from this record. `ServerContexts` does not hold combined requests.
- The transaction of `persist` compares the stored state with
  `Commit::previous` and fails if they differ. This covers several server
  instances.
- The server stores the `ProcessedUplink` with its response before it sends
  the response. After a crash between commit and response, copies of the
  request get `Pending`.
- The callers do not process unprotected messages with these functions.
- The callers apply the limits that replace the EDHOC abort: 2 failed
  `message_2` per BLE session (device), 16 per prefix and hour and 2^20 in
  total per session (server).

### 3.3 Device, gateway and server

`courier-device`:

```rust
Device::new(Config, storage: S, rng: R)
device.handle(now, Event, &mut impl BlePeripheral, &mut impl Application)
device.next_deadline() -> Option<Instant>
device.send(now, BindingId, code, &Body, lifetime) -> Result<UplinkId, Error>
device.provision_identity(&Identity), device.provision_binding(now, &HomeRecord)
enum Event { Tick, Boot, Connected, NotificationsEnabled { att_mtu }, MtuChanged { att_mtu },
             Frame(&[u8]), Disconnected, ClaimAction }
trait Application { freshness(..) -> Freshness; request(..) -> AppResponse; uplink_done(..) }
```

`courier-gateway`:

```rust
Gateway::new(Config, rng)
gateway.handle(now, Event, &mut Vec<Action>)
gateway.next_deadline() -> Option<Instant>
gateway.take_position_request() -> bool // after each event: true once per session if a position is of use
enum Event { Tick, Advertisement {..}, Connected {..}, ConnectFailed {..}, MtuChanged {..},
             Frame {..}, WritesDone { conn }, Disconnected {..}, Online(bool),
             PrepareOffline { carry_time_s }, Net { id, result },
             Position(Option<Fix>) }          // Fix { location, age }
gateway.snapshot(now) -> Snapshot, gateway.restore(now, Snapshot, off_for)
enum Action { Connect { addr }, Write { conn, frame }, Disconnect { conn }, Net { id, request },
              Cancel { id } }                 // the result of a wait request is not needed
enum NetRequest { Consent, Sync, Wait, BlobMap, BlobData }   enum NetResponse { Consent, Sync, Blob }
enum NetError { Connect, Rejected, TooLarge, Overloaded, Failed, Offline }
trait Transport { fn start(&mut self, id, request); fn cancel(&mut self, id) {} }
trait BleCentral { connect, write, disconnect }
addr::select(resolved, own_prefixes, allow_private) -> Vec<IpAddr>   // Section 6.1, step 2
dispatch(&mut Vec<Action>, &mut impl BleCentral, &mut impl Transport)
```

`courier-server`:

```rust
Server::new(Config, Identity, rng)
server.consent() -> Consent
server.sync(now, source: IpAddr, body: &[u8], &mut impl Application) -> SyncReply
server.open_wait(now, source, body, app) -> WaitReply          // Section 6.8, Config::wait
server.close_wait(WaitId) -> bool, server.open_waits() -> usize
server.take_answers(now) -> Vec<(WaitId, SyncResponse)>, server.next_answer()
server.send_request(now, &DeviceId, code, inner, SendOptions) -> Result<RequestHandle, Error>
server.abandon(now, handle), server.add_device(cred_i), server.remove_device(&DeviceId)
server.tick(now, app), server.next_deadline()
Server::{open, open_backup}(Config, Identity, rng, store: S), into_store()   // trait Store
server.respond(now, UplinkHandle, AppResponse)                 // response after the sync
server.add_blob(Vec<u8>) -> BlobRef, blob_map(&id), blob_data(&id)           // feature blob
server.offer_firmware(..), control_firmware(..), fw::status(&UplinkRequest)  // feature fw-update
enum SyncReply { Ok(SyncResponse), Rejected, TooLarge, Overloaded { retry_after_s } }
enum WaitReply { Now(SyncResponse), Open(WaitId), Rejected, TooLarge, Overloaded { retry_after_s } }
trait Application { uplink(..) -> AppResponse; downlink_done(..); sighting(..) }
```

The server does not hold a connection. After each function of `Server`, and at
`next_answer`, the host calls `take_answers` and sends what it gives.
`courier_net::server::Shared` does this. The server gives a new request to one
waiting gateway, selected at random, and to the others 5 s later.

Obligations of a gateway driver:

- A new `Gateway` is offline. The driver sends `Event::Online(true)`.
- The transport connects only to addresses that `addr::select` returns.
- The driver sends `Event::WritesDone` each time the write queue of a
  connection becomes empty. The gateway then sends the next blob unit.
- After a restart the driver gives the last `Snapshot` to `restore`.

`Store::commit` runs one atomic transaction with comparisons of the old
values. This permits a shared database. Only `MemoryStore` exists. The
server keeps an index in memory and expects to be the only writer. Several
instances need further work.

A handshake session has the key `store::SessionKey { device, message_1 }`.
`device` is `None` for an unprotected handshake and the `kid_I` of the
device for a key update. `message_1` is SHA-256(`message_1`). A key update
and an unprotected handshake with the same `message_1` are two sessions
(Section 9, gap 48).

### 3.4 Adapters

`courier-net`, server side:

```rust
Shared::new(server, app)                       // server and application behind one lock
shared.with(|server, app, now| ..) -> Result<T, Stopped>
shared.tick() -> Result<Duration, Stopped>, shared.is_stopped()
shared.close_waits()                           // at the stop: status 503 for waiting gateways
trait Service { consent, sync, wait, sync_body_max, blob_map, blob_data }
enum Wait { Now(SyncResponse), Open(Waiting), Rejected, TooLarge, Overloaded { retry_after_s } }
router(service) -> axum::Router
serve(listener, tls, service), serve_with(listener, tls, service, ServeOptions)
ServeOptions { tls_handshake_timeout, first_request_timeout, header_timeout, request_timeout,
               idle_timeout, max_connections, max_connections_per_prefix,
               max_concurrent_streams }
tls_config(chain_pem, key_pem) -> rustls::ServerConfig      // TLS 1.3 only
```

- A sync holds the lock of `Shared`. The consent and the blobs are copies
  outside the lock. `with` updates the copies. A blob uses its memory
  twice.
- After a panic under the lock the state in memory can be half changed.
  The next call loads the state from the store again (`distrust_memory`),
  and the server continues. The application keeps its own state in
  memory, so it must stay usable after a panic in one of its functions.
- `serve` uses these defaults: 10 s for the TLS handshake, for the first
  request and for a request header, 30 s for the body and the processing
  of a request (answer 408, 50 s more for a wait request), 60 s without a byte in either direction, 512
  connections in total, 32 per source prefix (IPv4 /24, IPv6 /48), 16
  concurrent HTTP/2 requests per connection. The connection limits count
  from the TCP accept. `max_connections` must stay below the file
  descriptor limit of the process.
- A waiting gateway uses one connection and no thread. Measured with 2,000
  gateways over TLS 1.3 and HTTP/2 on macOS (arm64): 49 KiB of memory for each one,
  connection and open request together
  (`cargo test --release -p courier-net --test wait -- --ignored --nocapture`).
- Not covered: a client that reads a response slowly but sends a byte
  within each 60 s, and a limit for the lifetime of a connection. Behind a
  reverse proxy the source address is the address of the proxy. The
  limits per source of the front end and of the server then apply to all
  gateways together. No option takes the address from a header of the
  proxy.

`courier-net`, client side: `HttpsTransport` implements
`courier_gateway::Transport`. It answers `NetError::Offline` for a name
without a configured address while the host has only loopback and
link-local addresses. The gateway then does not count a failed consent
check (gap 42). The adapter does not observe the interfaces; a product
sends `Event::Online` and `Event::PrepareOffline`.

## 4. Dependencies

Checked on 2026-12-23 on crates.io and in the repositories. Build host:
macOS, rustc 1.100.1.

| Crate | Version | Licence | Use | Reason and state |
|-------|---------|---------|-----|------------------|
| `lakers`, `lakers-shared`, `lakers-crypto-rustcrypto` | =0.8.0 | BSD-3-Clause | EDHOC | Only maintained `no_std` EDHOC crate found. Supports exactly method 3 and suite 2. Repository active (last commit 2026-12-15). The release on crates.io is from 2025-02-06; version 0.9.0 exists only in the repository. Pinned, because the security layer uses the low-level functions (`i_*`, `r_*`). |
| `liboscore`, `liboscore-msgbackend` | 0.2.7 | BSD-3-Clause | OSCORE | C library with Rust back ends (RustCrypto). Passes the RFC 8613 C.4/C.7 vector and the Courier contexts. Needs a C compiler and libclang (bindgen). |
| `coap-message`, `coap-message-implementations` | 0.3.7, 0.1.11 | MIT OR Apache-2.0 | Message type for `liboscore` | Required by `liboscore`. |
| `sha2`, `hmac`, `hkdf` | 0.10, 0.12, 0.12 | MIT OR Apache-2.0 | Identifiers, exporter | Same versions as in the dependency trees of `lakers` and `liboscore`. Newer major versions exist (0.11, 0.13) and would duplicate the crates. |
| `p256` | 0.13 | Apache-2.0 OR MIT | Key generation, point check, ECDSA verification of manifests (`courier-suit`) | Already in the tree through `lakers-crypto-rustcrypto`. |
| `minicbor` | 2.3 | BlueOak-1.0.0 | CBOR | `no_std`, no heap, explicit encoder and decoder. |
| `heapless` | 0.9 | MIT OR Apache-2.0 | Fixed-size containers | Same version as in `liboscore-cryptobackend`. |
| `rand_core` | 0.6 | MIT OR Apache-2.0 | Random number traits | Version that `lakers-crypto-rustcrypto` requires. |
| `subtle`, `zeroize` | 2.6, 1.8 | BSD-3-Clause; Apache-2.0 OR MIT | Constant-time compare, key erasure | |
| `reqwest` (rustls), `axum`, `axum-server`, `tokio` | 0.13, 0.8, 0.9, 1 | MIT / Apache-2.0 | HTTPS adapters | Tested on the loopback interface. |
| `rustls` | 0.23 | Apache-2.0 OR ISC OR MIT | TLS 1.3 settings of the server | Already in the tree through `reqwest` and `axum-server`. |
| `if-addrs` | 0.16 | MIT OR BSD-3-Clause | Prefixes of the own interfaces for the address filter | Release of 2026-12-07. |
| `rcgen` | 0.14 | MIT OR Apache-2.0 | Private CA of the demo and of the tests | Release of 2026-12-07. |
| `ctr`, `aes`, `p256` (`ecdsa`) | 0.9, 0.8, 0.13 | MIT OR Apache-2.0 | Encrypted and signed images in `courier-sim`, the tests of `courier-device` and the feature `author` of `courier-suit` | Versions that the tree already has or needs. |
| `cortex-m-rt`, `panic-halt` | 0.7.7, 1.0 | MIT OR Apache-2.0 | Example firmware | Releases of 2026-09-24 and 2024-10-25. |
| `btleplug`, `uuid`, `futures` | 0.13, 1, 0.3 | MIT/Apache-2.0/BSD-3-Clause | BLE central | Compiles on macOS. Not run. |
| `cddl-cat` | 0.7.1 | MIT | CBOR against CDDL, only in tests of `courier-core` | Release of 2026-02-15. `cddl` 0.10.7 was tested first and is not suitable: it rejects valid maps that contain `* ext-key => any`. |
| `rand_chacha` | 0.3 | MIT OR Apache-2.0 | Deterministic generator of the simulator | Only `courier-sim` and tests use it. |

Not selected:

- `oscore` 0.1.2 (pure Rust, MIT OR Apache-2.0): first release in July
  2026, 207 downloads, one author. Too young for a security dependency. It
  would remove the C compiler requirement. Not tested.
- Own OSCORE code on RustCrypto primitives: not done. The rules of this
  project forbid it while a maintained implementation exists.

### 4.1 Proof of the selection

Commands and results:

| Check | Command | Result |
|-------|---------|--------|
| All crates, host | `cargo test --workspace` | Pass, 485 tests. Section 2 has the numbers per crate. |
| Role and shared crates, release profile | `cargo test --release --all-features -p courier-core -p courier-security -p courier-device -p courier-gateway -p courier-server` | Pass, 400 tests. |
| Embedded target | `scripts/check-embedded.sh`, also with `--release`, `--features courier-device/blob` and `--features courier-device/fw-update` | `courier-core`, `courier-security`, `courier-device` build and the example firmware links for `thumbv7em-none-eabihf` with the Zephyr SDK 0.16.8 compiler. |
| Gateway has no key material | `cargo tree -p courier-gateway -e normal` | No `lakers`, `liboscore`, `courier-security`. |

What the tests show for the new mechanisms:

| Requirement | Result | Test |
|-------------|--------|------|
| EDHOC method 3, suite 2, `kid` references, 8-byte `kid_I`, `C_I` = 0, 4-byte `C_R` | Works. Sizes 37, 49, 28 bytes as in Appendix B. | `edhoc::tests::handshake_by_reference` |
| Credentials by value (local claim) | Works for credentials up to 190 bytes. | `handshake_by_value`, `large_credentials_and_ead_do_not_panic` |
| Device keeps the session after a failed `message_2` | Works. Every single-bit change fails, the genuine message then verifies. | `device_keeps_session_after_bad_message_2` |
| Server keeps the session after a failed `message_3` | Works with the low-level functions and a copy of the state. | `server_keeps_session_after_bad_message_3` |
| Access to the exporter, label 32768 | The `lakers` exporter takes the label as one byte. The security layer calls HKDF-Expand (`hkdf` crate) on `PRK_exporter`. Result equals `lakers` for labels 0 and 1 and equals Appendix B. | `exporter_matches_lakers`, `keys::tests::appendix_b_context_set` |
| One OSCORE context per request: ID Context, 7-byte `kid`, Partial IV 0, 9-byte option | Works. An independent AES-CCM decryption with the Sender Key and Common IV of Appendix B opens the ciphertext of `liboscore`. | `oscore::tests::derived_context_matches_appendix_b` |
| Empty Sender ID of the responder, response without Partial IV | Works. Response 2.04 is 15 bytes. | `byte_budgets_of_appendix_b`, `rfc8613_c4_c7_known_answer` |
| Response verifies with a context that is derived again from stored keys | Works. | `response_round_trip_and_rejections` |
| Rejection: other index, other direction, other context set, changed bytes, changed option | All fail. | same test |
| RFC 9529 Section 3 (method 3, suite 2) | Same `message_3`, Master Secret and Master Salt in both roles. The Initiator starts from X and H(`message_1`), because the trace offers suites 6 and 2. `C_R` of the trace has one byte. The tests use a function that exists only in test builds of the crate and accepts this length. The function of the device rejects the same `message_2`. | `edhoc::vectors::rfc9529_section_3_*`, `device_rejects_a_c_r_that_has_not_4_bytes` |
| EAD items in `message_1`, `message_2`, `message_3` | A non-critical item is ignored. A critical item is rejected, and the session stays usable. | `edhoc::tests::ead_items_in_message_1`, `ead_items_in_message_3`, `large_credentials_and_ead_do_not_panic` |
| RFC 9529 Section 4 | All 15 invalid messages are rejected. | `rfc9529_section_4_invalid_messages` |
| RFC 8613 C.4 to C.8 | Request, response and response with Partial IV open. Changed copies of C.5 and C.6 fail. | `rfc8613_c4_c7_known_answer`, `rfc8613_c5_c6_c8` |
| Power loss at every write, before and after the write takes effect | No index and no `kid` protects two messages. No downlink executes twice. A key update leaves one usable CUR. | `context_tests::power_loss_*` |
| CBOR against the CDDL of `spec.md`, read at test time | All encoders conform and are deterministic. Decoders accept nothing that the CDDL forbids, except unknown map keys. | `courier-core/tests/cddl.rs` |

### 4.2 Defects found in dependencies

The tests found these defects. Each one is reachable by an unauthenticated
peer unless noted. The security layer does not change the libraries. It
checks input before the call, or the workspace configures the library.

| # | Library | Defect | Measure |
|---|---------|--------|---------|
| 1 | `lakers-crypto-rustcrypto` 0.8.0 | Panic in ECDH when a public key is no point of P-256 (`G_X`, `G_Y`, static keys). | `cred::valid_x` checks every public key before the library sees it. |
| 2 | `lakers` 0.8.0 | `message_3` with a non-canonical byte string header is accepted, and a length byte above the message makes the parser read past the buffer (panic). | `transport::canonical_bstr`: only the deterministic encoding is accepted. |
| 3 | `lakers-crypto-rustcrypto` 0.8.0 | Integer underflow and panic for a `ciphertext_3` shorter than 8 bytes. | Length check before the call. |
| 4 | `lakers-shared` 0.8.0 | Panic in `ConnId::from_decoder` for a `C_R` longer than 7 bytes in `plaintext_2`. | Feature `max_connid_encoded_len_24`. |
| 5 | `lakers` 0.8.0 | Fixed buffers for the KDF context and the transcript hash overflow (panic) with an EAD item or a credential by value. | Features `max_kdf_content_len_1024`, `max_buffer_len_512`, message limit 256 bytes. |
| 6 | `lakers-shared` 0.8.0 | Panic in `Credential::by_value` for a credential above 190 bytes. | `CRED_MAX` = 190. |
| 7 | `lakers-shared` 0.8.0 | Integer overflow in the CBOR decoder on `plaintext_2`. It panics only with overflow checks (debug builds). | `overflow-checks = false` for this package in the root `Cargo.toml`. The value wraps as in a release build. A firmware workspace needs the same setting. |
| 8 | `liboscore` 0.2.7 | Panic ("Truncation failed") when the output buffer of the caller is too small. Not reachable by a peer. | Size check before the call. |
| 9 | `liboscore` 0.2.7 | Outer code of a response is 2.05. RFC 8613 Section 4.2 gives 2.04. Not protected data. | The layer reports 2.04 to the caller. |
| 10 | `crypto-bigint` 0.5.5, through `p256` 0.13.2 | Advisory RUSTSEC-2026-0387 of 2026-10-23: some operations that should be constant-time can branch on secret values. The fix is in 0.7.6 and later. `p256` uses the affected subtraction in the scalar reduction. A usable leak was not shown. | None. `lakers-crypto-rustcrypto` 0.8.0 requires `p256` ^0.13.2, so an update is not possible. The step needs an upstream change to `p256` 0.14. `scripts/check-advisories.sh` runs `cargo audit` if it is installed and reports the advisory. |

The parsers of `plaintext_2` and `plaintext_3` are tested with chosen
plaintexts (`edhoc::vectors::chosen_plaintexts_do_not_panic`): random
bytes, changed genuine plaintexts, EAD items and credentials by value. The
test derives the keys of the RFC 9529 trace, as an unauthenticated peer
can. No panic was found with the measures above. This is no proof. Defects
1 to 7 show that `lakers` 0.8.0 is not hardened against malformed input. The
repository works on panic-freedom proofs (commits of December 2026). A
change to a release that contains them is recommended when it exists.
Measure 7 changes a build setting of a cryptographic library and needs the
confirmation of the author.

Measure 7 has effect only in the workspace that builds the firmware. Cargo
reads profile entries only from the workspace root. A product workspace
without the entries panics on a crafted `message_2` of an unauthenticated
peer when overflow checks are on, as in debug builds. The crate
documentation of `courier-security` and the `README.md` state the
requirement. The security layer cannot check the input first, because
`lakers` decrypts and decodes `plaintext_2` in one function. The test
`chosen_plaintexts_do_not_panic` fails in a workspace without the entries.
The defect needs a fix in `lakers`.

### 4.3 Build requirements

- Host: Rust 1.89 or later, a C compiler and libclang (for `liboscore`).
- `thumbv7em-none-eabihf`: an ARM C compiler with libc headers.
  `scripts/check-embedded.sh` uses `arm-none-eabi-gcc` from `PATH` or the
  Zephyr SDK in `ZEPHYR_SDK_INSTALL_DIR`. Apple clang alone is not
  sufficient, because it has no `string.h` for the target.
- The embedded check builds the libraries and links the example firmware.
  The image has 220 KB of code and constants without features and 236 KB
  with `fw-update` (release profile, optimized for speed). It uses no heap.
  Stack use is not measured. `lakers` uses several buffers of 256 to 1024
  bytes on the stack with the configured features.

## 5. State of the work

| Step | State |
|------|-------|
| Shared crates | Done |
| Online path, offline store-and-forward, blobs, firmware messages in device, gateway and server | Done, except the points in Section 8 |
| Simulator | Done |
| Adapters and demo programs | Done. The BLE adapter ran with BlueZ and a virtual controller, not with a radio. |

### Simulator

`World` moves the time to the next deadline or event. Each device, gateway
and server has its own seeded generator. The configurable properties are:

- BLE link: loss of advertisements, failed connections, loss and
  duplicates of frames, connection time, latency, throughput, ATT_MTU.
  A contact window ends the link at a given time.
- Network: latency, loss of the request, loss of the response after the
  server processed the request, duplicate requests.
- Device: reboot with the storage, clock error. Server: restart with the
  store or with a backup. Gateway: restart with its snapshot, offline
  times.

Order inside one BLE link stays intact (Section 4.3). Requests and
responses between gateway and server pass through the CBOR encoder and
decoder.

`World::check` tests these properties in every scenario and world:

- No OSCORE option protects two different requests, and no request has two
  different responses.
- A server gives an uplink to its application once. A device executes a
  request once.
- A result exists only if the other endpoint processed the message.

A random world has 36 h with failures and 6 h without. After that every
accepted uplink and downlink has a response. `sweep::run` accepts two
exceptions, checks their conditions and counts them: an uplink whose index
left the window (Section 8.4), and the late handshake of gap 46. The
random worlds with an odd seed use wait requests (Section 6.8). The random worlds contain no
key update, no recovery, no change of server and no firmware update. The
scenarios cover these cases.

Five changes were made to a copy of the code to test the tests: reuse of
uplink indexes after a reboot, Echo check removed, delivery of downlinks
without the check of the server name, server commit that is not durable,
no second offer after an ACK. A test failed for each of them.

A reviewer changed one constant or one condition at a time in 191 places.
Tests failed for 168 of them and one made the tests hang. The review step
added tests for the relevant survivors (Section 7.1). Each test of the
review step was checked with a change of the code that it covers, and
failed with it. Two survivors have no test: `Session::all_settled` in the
close condition of the device, and one condition in the uplink path of
`courier-gateway/src/machine.rs`.

Sweep after the review step, 60 s each in the release profile: seeds from
0, from 100000 and from 300000. Section 7.1 has the result.

## 6. Replaceable decisions

| Open decision | Current choice | Where it is isolated |
|---------------|----------------|----------------------|
| Gateway to server transport | HTTPS | `courier_gateway::Transport`, `NetRequest`, `NetError` and `courier_server::SyncReply` carry no HTTP terms. HTTP is only in `courier-net`. |
| Offline delivery with tags | On by default, setting per device | `courier_server::Config::offline_delivery_default`, plus a setting per device in the server. Tags are only data in `sync::Downlink`. |
| Advertisement profile | Profile L (128-bit UUID) | `courier_core::adv::Profile`. Profile S uses `PROFILE_S_UUID16_TBD` and `PROFILE_S_UUID16_IS_PLACEHOLDER`. |
| Blob transfer | Optional | Feature `blob` in device, gateway, server. Formats are in `courier-core`. |
| SUIT profile | Optional. The device calls `Application::fw_verify_manifest`. `courier-suit` is the processor for one fixed manifest structure (`docs/zephyr.md` 7.3). `minicbor` reads the CBOR and `p256` verifies the signature. No external SUIT or COSE library is used: `coset` 0.4.2 needs `alloc`. | Feature `fw-update` in device and server. `courier-zephyr` connects the trait to `courier-suit`. Other products use `courier_device::fw_verify_suit` (feature `suit`). |
| EDHOC and OSCORE libraries | `lakers`, `liboscore` | Only `courier-security` uses them. Its public types contain no library type. |

## 7. Requirements, crates and tests

The table names the tests per requirement. Unit tests are in the crate of
the column "Crate" (`src/tests*`, or the named module). End-to-end tests
are in `crates/courier-sim/tests`: `scenarios.rs` (23), `attacks.rs` (13)
and `sweep.rs`.

The assignment of the tests of the first implementation steps follows
their names and the mutation check of the review (Section 5). The tests of
the review step (Section 7.1) were each checked against a change of the
code. "Missing" in the last column names what has no test or no code.

| Section | Requirement | Crate | Tests | Missing |
|---------|-------------|-------|-------|---------|
| 2.4 | Ignore unknown versions and unknown map keys | core | `adv::rejects_foreign_truncated_and_other_versions`, `cbor::info_rejects`, `cbor::info_ignores_unknown_keys_and_finds_advertised`, `tests/cddl.rs` | |
| 3.1 | Server name rules, hint | core | `cbor::server_name_rules`, `ids::appendix_b_hint` | |
| 3.1 | Destination from `info`, never from the hint alone | gateway | `uplink_goes_only_to_the_named_server`, `hint_becomes_known_only_with_a_valid_info`, `at_most_4_names_per_hint` | |
| 3.2 | 2 bindings, separate contexts and EID keys | device | `handshake::two_bindings_use_different_c_i_and_stay_separate`, `sessions::entries_of_a_deleted_binding_are_closed_in_the_session`; scenario `two_servers_behind_one_gateway` | |
| 3.3 | EID from `K_eid`, `EID_hs`, counter reserve, address change with `n` | core, security, device | `ids::appendix_b_eid_and_tag`, `ids::appendix_b_eid_hs`, `index::*` (EID counter), `sessions::eid_and_address_change_together`, `sessions::failed_counter_write_and_failed_address_change`, `power::loss_during_the_reboot`, `power::missing_counter_or_dead_storage_keeps_the_device_silent` | |
| 3.3 | EID window: evidence only raises, `age` not used, margins 96 and 32, search up to 4096 | server | `eid::window_formula`, `eid::evidence_only_raises`, `eid::window_has_at_most_4096_values`, `sightings_resolve_inside_the_window`, `search_after_a_verified_uplink`, `ambiguous_short_eid_is_no_evidence`, `eid_of_another_device_is_no_evidence_for_the_sender` | |
| 3.4, 3.5 | Tag, `msg-id` | core | `ids::appendix_b_eid_and_tag`, `ids::appendix_b_msg_id_and_req_hash` | |
| 4.1 | Advertisement bytes of Profile S and L, flags | core | `adv::appendix_b_profile_s`, `adv::appendix_b_profile_l`, `adv::flags_round_trip` | Profile S uses a placeholder UUID |
| 4.1 | Entries alternate, `DATA_READY` per entry, intervals | device | `sessions::interval_table`, `sessions::state_table_of_the_device`, `handshake::recovery_after_7_days_and_20_acknowledged_uplinks` (two entries) | The alternation is a duty of the BLE driver and has no test |
| 4.2 | `info` format and sizes, entry match, disconnect on mismatch | core, gateway | `cbor::appendix_b_info_sizes`, `info_mismatch_and_wrong_first_message_disconnect`, `oversized_info_disconnects_and_missing_info_times_out` | |
| 4.3 | Frames, segmentation, reassembly, limits, segment counts | core | `frame::*` (5 tests), `tests/malformed.rs` | |
| 4.3 | ACK or NACK per message, at most 8 open, entries 254 and 255 never forwarded | device, gateway | `downlinks::limit_of_8_open_messages`, `sessions::messages_above_the_limit_get_no_ack`, `unacked_window_of_8`, `local_entries_and_unknown_entries_are_never_forwarded` | |
| 4.3 | Gateway discards uplinks below 4 or above 1152 bytes | gateway | `uplink_length_limits` | |
| 4.4 | Session rules, END void rules, timeouts 3 s, 5 s, 30 s, WAIT | device, gateway | `sessions::notifications_not_enabled`, `sessions::inactivity_limit_and_what_restarts_it`, `sessions::wait_extends_the_limit_once`, `sessions::session_lasts_at_most_30_s`, `sessions::disconnects_when_both_ends_are_valid`, `sessions::no_end_between_the_segments_of_a_downlink`, `further_uplink_voids_the_end_of_the_gateway`, `collection_ends_after_100_ms_without_end`, `wait_frames`, `no_wait_without_a_pending_answer_and_30_s_limit` | The optional second connection. One mutant of the close condition survived (Section 5) |
| 4.5 | Uplink and device state tables, re-offer timer, lifetime, identical bytes | device | `uplinks::reoffer_timer_and_identical_bytes`, `queue::tests::reoffer_timer_bounds`, `uplinks::lifetime_and_expiry`, `uplinks::nack_and_missing_ack_hand_the_uplink_off`, `uplinks::an_offer_of_a_handed_off_uplink_does_not_change_k_or_the_timer`, `uplinks::at_most_8_handed_off_uplinks_the_oldest_first`, `uplinks::queue_survives_a_reboot`, `sessions::state_table_of_the_device` | |
| 4.5 | Handshake and control messages are not dropped for application uplinks | device | `uplinks::rejected_calls_of_send`, `uplinks::uplinks_wait_for_the_first_context` | Not checked by a mutation |
| 4.6 | Connection budget, connectable states | device | `sessions::budget_and_connectable_states`, `claim::the_budget_does_not_apply_in_the_window`; sim attack `occupied_connection` | |
| 4.6 | Hold-down, connect conditions, limits for unknown hints | gateway | `hold_down_beats_data_ready_and_ends_after_60_s`, `new_downlink_ends_the_hold_down`, `downlink_from_before_the_session_does_not_end_the_hold_down`, `known_hint_connects_only_for_data_ready`, `unknown_hint_limits`, `claim_flag_prevents_a_connection_except_for_the_claim_tool`, `failed_consent_stops_connections_for_data_ready`, `failed_name_with_the_same_hint_stops_connections_as_section_4_6_says` | |
| 5.1 | Message format, size limits, gateway treats messages as opaque | core, gateway | `coap::*` (4 tests), `arbitrary_bytes_are_forwarded_unchanged`, `downlink_above_the_device_limit_is_not_sent` | Block-wise transfer |
| 5.1 | Device ignores unprotected messages except `message_2` and 4.01 by token | device | `handshake::other_unprotected_messages_do_not_change_the_handshake`, `uplinks::only_protected_uplinks_after_the_handshake`, `handshake::unprotected_4_01_is_a_hint_only_after_24_h`, `handshake::limits_of_t_401`, `handshake::t_401_and_a_restart`, `handshake::a_device_that_starts_often_recovers`, `recovery_after_4_hours`, `forged_4_01_every_hour_for_72_hours`, `a_hostile_gateway_relays_the_recovery`, `a_hostile_gateway_beside_an_honest_one`, `many_devices_after_a_restore` | |
| 5.1 | Tokens: length, no reuse while pending | device, server | `uplinks::tokens_are_unique`, `a_copy_gets_the_stored_response_with_its_own_token` | |
| 5.2 | Only a verified OSCORE response completes an uplink; both response paths | device, sim | `uplinks::response_in_the_same_session`, `uplinks::response_through_another_gateway_in_a_later_session`; attacks with forged acknowledgements, errors and responses | |
| 5.3 | One response per downlink request; at most 4 open per binding | device, server | `downlinks::request_and_response`, `send_request_refusals`, `downlink_until_the_verified_response`, `abandoned_requests` | |
| 5.4 | `req-hash`, response cache before OSCORE, one atomic write of record and response, retention 96 h, 4 slots in the device | core, security, device, server | `ids::appendix_b_msg_id_and_req_hash`, `context_tests::device_duplicate_rule`, `server_duplicate_rule_and_window`, `power_loss_never_executes_a_downlink_twice`, `downlinks::a_copy_gets_the_stored_response_with_its_own_token`, `downlinks::changed_requests_are_discarded_and_do_not_block_the_genuine_one`, `downlinks::a_request_without_storage_is_not_executed`, `uplink_is_processed_once`, `stored_response_lives_96_h`, `limit_of_stored_responses`, `responses_outlive_their_context_set`, `storage_faults_never_reuse_a_nonce`, `a_failed_write_takes_the_request_back` | Several server instances |
| 5.5 | Echo per resource, lifetimes, value invalid after reboot | device, server | `downlinks::echo_for_harmful_requests`, `echo_repeats_the_request`; attacks `delayed_downlink_is_not_executed`, `replayed_downlink` | The library has no default of 24 h. The application chooses the lifetime |
| 5.5 | Execution in index order, 4.09 for a lower unprocessed index | security, device | `context_tests::device_order_rule_and_cache_slots`, `order_rule_across_a_key_update`, `downlinks::order_of_the_indexes` | |
| 5.6 | `ctl-up`, `ctl-down`, home record formats; when a control request is sent | core, device, server | `cbor::appendix_b_ctl_up`, `cbor::ctl_down_round_trip`, `downlinks::control_resource`, `uplinks::control_request_after_a_reboot_and_after_24_h`, `sessions::control_interval_is_between_24_h_and_7_days`, `control_requests_and_home_record`, `control_resource_rejections`, `home_record_that_does_not_fit` | |
| 6 | No credentials, cookies, redirects, early data; TLS 1.3 | net | `https::redirects_and_wrong_bodies`, `https::no_request_without_a_trusted_connection` | Public Web PKI |
| 6.1 | Consent check, address filter, cache times, limits for new names, 4 names per hint | gateway, net | `no_device_data_before_the_consent_check`, `consent_body_must_fit`, `consent_failures_double_up_to_24_h`, `consent_validity_is_bounded_and_renewed_on_demand`, `ten_failed_checks_for_new_names_per_hour`, `thirty_checks_for_new_names_per_hour`, `two_new_names_per_registrable_domain`, `at_most_4_names_per_hint`, `check_without_internet_is_no_failure_of_the_name`, `addr::*` (5 tests), `client::tests::host_without_a_routable_address_is_offline` | The public suffix list is an interface only. DNS is not tested |
| 6.2, 6.3 | Sync triggers, state separated by server name, sighting rules, sizes | core, gateway | `sync::appendix_b_sync_request`, `sync::sync_request_rejects`, `malformed::sighting_values_outside_the_range_do_not_reject_the_request`, `malformed::default_downlink_budget_is_16384_bytes`, `sightings_are_collected_and_repeated_after_the_interval`, `rssi_and_location_only_after_info`, `location_is_off_by_default_and_rounded`, `precision_is_per_server`, `a_server_that_was_not_chosen_never_gets_exact`, `location_off_sends_none`, `a_stale_position_is_not_sent`, `an_offline_pickup_keeps_its_position_and_its_time`, `one_position_request_per_session`, `each_server_of_a_device_gets_the_position_of_the_pickup`, `a_position_after_the_pickup_goes_out_once`, `a_position_before_the_pickup_needs_no_further_event`, `a_failed_request_with_a_location_is_repeated_with_it`, `the_sighting_travels_with_the_uplink_if_it_has_a_location`, `position_none_deletes_attached_positions`, `coarse_keeps_a_large_accuracy`, `a_fixed_position_does_not_expire`, `wants_position_only_when_a_location_is_owed`, `no_location_without_info`, `bodies_stay_below_65536_bytes`, `bodies_with_sightings_beside_uplinks_stay_below_65536_bytes`, `entries_of_one_device_are_separate`, `failure_of_one_server_does_not_stop_another`, `prepare_offline_repeats_sightings_with_the_carry_time` | |
| 6.4 | Response format, status 0, 1, 2, downlink handling, delivery limits, error mapping | core, gateway, server, net | `sync::appendix_b_sync_response`, `sync::sync_response_rejects_and_limits`, `status_0_1_2_and_missing_results`, `failures_back_off_from_60_s_to_1_h`, `rejected_request_is_split_into_items_with_a_new_check`, `too_large_request_is_split`, `status_2_asks_twice_and_then_ends`, `delivery_limits_per_session_and_eid`, `wake_connects_and_other_downlinks_wait`, `server_cannot_wake_devices_of_another_server`, `downlink_ttl`, `late_response_is_delivered_by_msg_id`, `sync_rejections`, `rejected_uplinks_get_status_0`, `response_later`, `server::tests::status_codes_of_section_6_4`, `https::status_codes_and_body_limit` | |
| 6.5 | Forwarding rules, uplink TTL 24 h, no relay | gateway | `offline_gateway_ends_at_once_and_stores`, `uplink_ttl_is_24_h`, `sightings_wait_for_the_internet_and_expire`, `snapshot_and_restore`, `identical_uplink_is_stored_once` | The demo does not write the snapshot to a file |
| 6.6 | Pending downlinks, responses for copies, online path, offline tags and copy limits, verification before costly work | server | `one_downlink_carries_all_reported_eids_of_a_device`, `copy_and_sighting_give_a_late_response_once`, `offline_tags_cover_the_carry_time`, `offline_copies_are_limited`, `downlink_budget`, `handshakes_per_sync`, `limits::*` | |
| 6.7 | Cache shares, limits per EID and session, NACK when full | gateway | `cache::*` (8 tests), `full_share_gives_nack_1`, `sixteen_uplinks_per_session`, `full_uplink_limit_of_an_eid_stops_connections`, `heard_table_is_bounded` | |
| 6.8 | Wait resource: version, limits, 50 s, one gateway first, no right beyond a sync; gateway rules for `near`, spacing, failures, one request per name; connection at once (4.6) | core, server, gateway, net | `wait::*` in server and gateway, `tests/wait.rs` in net; scenarios `a_call_reaches_a_device_near_an_online_gateway_in_seconds`, `old_servers_and_old_gateways_work_as_before`, `an_idle_gateway_waits_with_few_requests`, `a_call_while_the_address_changes_or_the_connection_fails`, `hostile_gateways_keep_no_call_from_the_others`, `a_restart_of_the_server_ends_the_waits_and_calls_work_again` | The app for phones |
| 7 | Blob format, frames, device and gateway rules | core, device, gateway, server, net | `blob::*` in core, `blob::*` in device (12 tests), `tests_blob::*` (5 tests), `gateway blob::*`, `blob_resources`, `https::all_resources_of_a_server`; sim firmware scenarios | Blob hints from the server |
| 8.1 | Credentials, static key only for EDHOC | security, server | `cred::*` (2 tests), `unknown_and_revoked_devices_cannot_complete`, `device_list`, `removed_device_leaves_nothing` | Hardware key storage |
| 8.2 | EDHOC parameters, messages over CoAP, sizes 63, 56, 80 | security | `edhoc::handshake_by_reference`, `transport::appendix_b_message_sizes`, `edhoc::ead_items_in_message_1`, `edhoc::ead_items_in_message_3`, `edhoc_vectors::device_rejects_a_c_r_that_has_not_4_bytes`, RFC 9529 traces | Suites 0 and 3 |
| 8.2 | Verify `message_2` against pinned `CRED_R` only; context active after the verified response; new control request | security, device | `edhoc::device_keeps_session_after_bad_message_2`, `context_tests::first_handshake_end_to_end`, `handshake::online_handshake`, `handshake::two_accepted_credentials` | |
| 8.3 | Device handshake rules: one session, 72 h, replacement, identical bytes, no second `message_3` | device | `handshake::store_and_forward_with_identical_bytes`, `handshake::handshake_session_ends_after_72_h`, `handshake::the_combined_request_is_replaced_after_3_offers_and_24_h`, `handshake::late_message_2_is_ignored`, `handshake::bad_message_2_keeps_the_session_and_ends_the_connection_at_the_second`, `handshake::handshake_survives_a_reboot_at_each_step`, `power::first_handshake` | |
| 8.3 | Server handshake rules: session per `message_1`, stored `message_2`, session kept after failure, commit of both parts, limits, order rule, eviction | security, server | `edhoc::server_keeps_session_after_bad_message_3`, `edhoc::malformed_messages_do_not_panic`, `context_tests::server_order_rule_for_sessions`, `first_handshake_with_copies`, `changed_combined_request_keeps_the_session`, `failed_combined_requests_per_prefix_and_hour`, `failed_combined_requests_in_total`, `failure_reservation_is_durable`, `order_rule_for_sessions`, `pending_sessions_limits_and_expiry`, `default_limit_of_1000_pending_sessions_per_prefix`, `session::tests::eviction_order`, `key_update_names_the_same_device`, `foreign_key_update_does_not_block_message_1`, `key_updates_with_the_same_message_1_are_separate`, `newer_key_update_session_survives_an_older_one`, `key_update_sessions_per_device`, `completed_handshakes_per_device` | |
| 8.4 | Key schedule, derived contexts, option of 9 bytes, one request and one response per context | security | `keys::appendix_b_context_set`, `oscore::*` (5 tests) | Cryptographic review (R-01) |
| 8.4 | Uplink index rules, reserve before use, windows, expiry at H - 64 | security, device | `index::*`, `context_tests::power_loss_never_repeats_an_uplink_index`, `power_loss_between_store_and_use`, `uplinks::uplink_index_window` | |
| 8.4 | Downlink index rules, store before release, windows 4 and 32 | security, server | `index::*`, `context_tests::server_limits_open_requests`, `device_cache_outlives_the_index_window`, `downlink_index_window`, `rekey_uses_the_reserved_index` | |
| 8.4 | Two contexts with the same `kid`: server tries each | security, server | `context_tests::equal_kids_in_two_sets`, `equal_kids_of_two_devices` | |
| 8.5 | Key update steps, CUR, NEXT, PREV | security, device, server, sim | `context_tests::key_update_steps`, `power_loss_during_key_update`, `handshake::key_update_after_30_days`, `handshake::rekey_of_the_server_and_prev`, `handshake::refused_key_update_comes_again_after_24_h`, `handshake::rekey_is_repeated_after_its_session_expired`, `power::key_update`, `key_update_steps`; key update scenarios | |
| 8.5 | Recovery conditions, at most one per 24 h | device, server, sim | `handshake::recovery_after_7_days_and_20_acknowledged_uplinks`, `handshake::a_repeated_ack_counts_once_for_the_recovery`, `handshake::a_4_01_after_a_recovery_ends_exactly_its_uplink`, `handshake::a_delayed_response_under_prev_does_not_stop_the_rule`, `handshake::after_a_false_recovery`, `handshake::an_old_record_of_a_recovery_has_no_effect`, `handshake::a_4_01_after_a_key_update_ends_nothing`, `the_first_recovery_restores_the_uplinks`, `handshake::unprotected_4_01_is_a_hint_only_after_24_h`, `handshake::a_false_recovery_keeps_the_current_context`, `handshake::at_most_one_recovery_start_per_24_h`, `handshake::a_new_recovery_waits_24_h_after_the_last_one_without_result`, `handshake::a_verified_response_ends_the_wish_for_a_recovery`, `unknown_context_gets_a_hint_without_state`; scenario "server lost its contexts" | A recovery waits for an unanswered key update (gap 26) |
| 8.6 | Change of server, version rule, 14 days, special cases | device, server | `change::*` (10 tests), `power::change_of_server`, `release_deletes_the_contexts`, `release_under_prev_deletes_nothing`; scenarios for the change of server | |
| 8.7 | Local claim: window, 3 handshakes, code check, permission | device, security | `edhoc::handshake_by_value`, `claim::*` (8 tests), `power::local_claim`, `power::claim_with_a_storage_that_fails_for_some_time`, `downlinks::a_claim_code_outside_the_claim_has_no_effect` | The claim tool. A device without a binding cannot show `CLAIM` (gap 27) |
| 8.8 | Reflector limits, isolation between servers, untrusted input | gateway, server, sim | `random_events_keep_the_invariants`, `mutated_input`, `malformed::*` in device and core; attacks `gateway_as_reflector`, `server_that_queues_messages_for_devices_of_another_server`, `false_delivery_report_of_a_gateway`, `false_delivery_report_of_another_server` | Long fuzzing runs |
| 8.9 | Sightings retention on the server | server | None | The server gives sightings to the application and keeps only EID evidence. Retention is a duty of the application |
| 9 | Parameter values | core | Constants in `consts`. Exact tests of the review step for ATT_MTU 185, the 10 % share, 1000 sessions per prefix, the 7 days of the control interval and the budget of 16384 bytes | |
| App. A | Firmware messages, state machine, rules 1 to 9 | core, device, server, sim | `fw::*` in core, `fw::*` in device (11 tests), `suit::*` in device (10 tests, signed manifests, two slots, power loss at each write), `courier-suit`, `tests/cddl.rs` (firmware messages); scenarios "firmware over several contacts" and "firmware with wrong signature" | The simulator uses a signed test format and not `courier-suit` |
| App. B | All byte budgets and test vectors | core, security | Appendix B tests named above | Two errors of the appendix (gaps 4 and 16) |

### 7.1 Tests of the review step

Two reviews examined the implementation. Each finding has a test that
failed before the correction, or that fails with a change of the code that
it covers.

| Finding | Correction | Test |
|---------|------------|------|
| A registered device sent the `message_1` of another device as its own key update and blocked the unprotected handshake | The session key contains the kind and, for key updates, the device (gap 48) | server `foreign_key_update_does_not_block_message_1`, `key_updates_with_the_same_message_1_are_separate`, `key_update_names_the_same_device` (changed: an unprotected copy is another session) |
| The HTTPS front end had no time limit for requests and no connection limit | `ServeOptions` (Section 3.4) | net `incomplete_requests_do_not_hold_connections`, `slow_body_gets_408`, `idle_connection_ends`, `connection_limits`. These tests wait up to 300 ms of real time for the server to end a connection |
| An uplink record of a deleted binding could go to the next server in this place | `create_binding` erases every slot without an uplink of another binding and fails if it cannot | device `change::uplink_of_a_deleted_binding_does_not_go_to_the_next_server`, `change::no_new_binding_while_old_uplink_records_cannot_be_erased` |
| The device accepted a `C_R` of 1 to 7 bytes | Only 4 bytes (gap 50) | security `device_rejects_a_c_r_that_has_not_4_bytes` |
| Consent and blob requests waited for the lock of the server, and the server continued after a panic | Copies outside the lock. After a panic the server loads its state from the store | net `consent_and_blobs_do_not_wait_for_a_sync`, `the_server_continues_after_a_panic_under_the_lock`; server `a_panic_of_the_application` |
| The accepted firmware sequence number dropped when the binding ended | The number stays (Appendix A, rule 2) | device `fw::accepted_number_stays_when_the_binding_ends` |
| One `int` outside the range of the decoder rejected a sync request | The optional value is dropped (gap 49) | core `malformed::sighting_values_outside_the_range_do_not_reject_the_request` |
| A copy of a processed uplink got an unprotected 4.01 after 96 h | Processed indexes of the window stay in the search index and are discarded (gap 35) | server `stored_response_lives_96_h` (changed) |
| The HTTPS adapter never reported "offline" | `NetError::Offline` without a routable address | net `client::tests::host_without_a_routable_address_is_offline` |
| Rules without an effective test | Tests added or made strict | device `the_combined_request_is_replaced_after_3_offers_and_24_h` (asserts the new `message_1`), `rekey_is_repeated_after_its_session_expired`, `a_repeated_ack_counts_once_for_the_recovery`, `control_interval_is_between_24_h_and_7_days`, `blob_want_follows_end_and_needs_the_mtu` (185); server `eid_of_another_device_is_no_evidence_for_the_sender`, `newer_key_update_session_survives_an_older_one`, `default_limit_of_1000_pending_sessions_per_prefix`; security `ead_items_in_message_1`, `ead_items_in_message_3`; gateway `att_mtu_185_is_enough_for_blob_transfer`, `cache::share_of_unchecked_names_is_10_percent`; core `default_downlink_budget_is_16384_bytes` |

Findings without a change of behaviour:

- A name with the hint of a genuine server and a failed consent check
  stops connections to devices of that server. Section 4.6 requires this.
  The test `failed_name_with_the_same_hint_stops_connections_as_section_4_6_says`
  fixes the behaviour. Gap 47 proposes a change.
- A recovery waits for an unanswered key update for up to 72 h. Section 8.3
  allows one handshake session per binding. Gap 26 proposes a change.
- `lakers-shared` needs `overflow-checks = false` (Section 4.2, defect 7).
  The requirement is documented. The defect is open.
- RUSTSEC-2026-0387 in `crypto-bigint` (Section 4.2, defect 10) is open.

Sweep after the review step (`target/sim/release/examples/sweep 60 <seed>`):

| First seed | Worlds | Failed seeds | Uplinks outside the window | Late handshakes (gap 46) |
|------------|--------|--------------|----------------------------|--------------------------|
| 0 | 4444 | 0 | 0 | 0 |
| 100000 | 4433 | 0 | 2 | 1 |
| 300000 | 4448 | 0 | 2 | 1 |

## 8. Out of scope

- Tests on hardware. The drivers for Zephyr are in the repository
  `courier-zephyr`. `docs/limits.md` has the results of the first test on a
  microcontroller.
- Block-wise transfer and a second BLE connection of a device.
- A durable `Store`, and storage of the gateway snapshot in a file.
- A way to take the source address of a gateway from a reverse proxy.
- Observation of the network interfaces in the gateway adapter.
- A tool for the local claim. The gateway can connect for a claim, but no
  program sends the claim code.
- Blob hints from the server.
- Phone gateways (iOS, Android) and background scanning.
- A public deployment with DNS and Web PKI certificates. The consent check
  is tested with the simulated transport and on the loopback interface.
- Server operation with several instances and a shared database.
- Hardware-protected key storage. `docs/zephyr.md`, Section 6 states what
  the nRF54L15 offers and what `lakers` and `liboscore` cannot use.
- The public suffix list for the limit of 2 names per registrable domain
  (Section 6.1, SHOULD, only if the platform provides the list).
- EDHOC cipher suites 0 and 3 (Section 8.2, MAY). `lakers` supports only
  suite 2.
- SUIT outside the one structure of `docs/zephyr.md` 7.3: several components,
  dependencies, severable members, reports, other algorithms.
- Measurements of energy, contact time and throughput.
- A cryptographic review.

## 9. Spec gaps and deviations

Each gap is marked with `SPEC-GAP:` in the code where code exists. The
implementation takes the smallest safe interpretation. `spec.md` is
unchanged in these points. The last column proposes a change of `spec.md`
for the author. Quotations in the table have the wording of the revision
of 2026-12-23. The edition of December 2026 corrected the texts of gaps
4 and 16 and fixed the form of the EID in Profile L (gap 29). Appendix D
of `spec.md` lists the open points of the specification and names the
gap numbers of this table.

Gaps that need a decision of the author, because the code follows a text
with a known weakness or because two safe readings exist: 26, 28, 35, 46,
47. Gaps that need the cryptographic review together with R-01: 1, 2, 3,
19, 48, 50.

| # | Section | Gap | What the code does | Proposed change of the specification |
|---|---------|-----|--------------------|--------------------------------------|
| 1 | 5.4, 8.3, 8.8 | EDHOC does not authenticate the CBOR header of `message_3`. A gateway can change the header. The changed copy has another `req-hash`, and the server then discards the genuine copy under Section 5.4, step 2. | Accepts only the deterministic encoding of `message_3`. | Section 8.3: "The server MUST discard a combined request whose `message_3` is not a byte string in the shortest encoding." |
| 2 | 5.4, 8.4 | The 9 bytes of the OSCORE option are a sender rule. A receiver that accepts another encoding has the problem of gap 1 for every request. | Accepts only `09 00 kid` in a request and only an empty option in a response. | Section 8.4: "A receiver MUST discard a request whose OSCORE option differs from these 9 bytes, and a response whose OSCORE option is not empty." |
| 3 | 8.4 | The exporter label 32768 needs 3 bytes in CBOR. `lakers` supports labels of one byte. | Calls HKDF-Expand on `PRK_exporter` with the `hkdf` crate. The result equals `lakers` for labels 0 and 1 and equals Appendix B. | Appendix B: add the input bytes of the EDHOC_KDF call for the label, so that an implementation can check the encoding. |
| 4 | App. B | The text calls `G_X` = `00 01 .. 1f` "not a valid point". The value is the x coordinate of a point of P-256. | A server accepts this `message_1`. | Delete the remark, or use a value that is no x coordinate. |
| 5 | 8.1 | No limit for the size of a credential. | At most 190 bytes (limit of the EDHOC library). | Section 8.1: "A credential has at most 190 bytes." |
| 6 | 5.1 | The outer code of protected messages is not stated. | POST and 2.04, as in RFC 8613. | Section 5.1: state the outer codes 0.02 and 2.04. |
| 7 | 5.1 | The code of the unprotected `message_2` is not stated. | Only a 2.04 response without OSCORE option is `message_2`. | Section 5.1: "`message_2` is a 2.04 response without OSCORE option." |
| 8 | 4.3 | No receiver rule for MSG header bit 4 = 1. | Ignores the bit. | "A receiver ignores bit 4." |
| 9 | 4.3 | No rule for a CTRL frame with extra or missing bytes. | Ignores extra bytes. A shorter frame is an error. | State both rules. |
| 10 | 7.3 | No rule for BLOB header bits 5-0. | Ignores a frame whose header is not 0x80. | "A receiver ignores a BLOB frame whose bits 5-0 are not 0." |
| 11 | 4.3 | No rule for a segment with another message number. | Discards the incomplete message. | State the rule. |
| 12 | 4.3, 4.4 | No receiver rule for WAIT with 0 or more than 10 seconds. | The device ignores 0. Values above 10 count as 10. | State the rule. |
| 13 | 3.1 | IP address literals are forbidden, but no test is defined. | Rejects a name whose last label has only digits. | "A server name whose last label consists only of digits is invalid." |
| 14 | 6.4 | No rule for a downlink TTL above 86400 s. | The gateway uses 86400 s. | "A gateway uses 86400 s for a larger value." |
| 15 | 8.2 | Only non-critical EAD items are covered. | Rejects a message with a critical item. | "A receiver discards a message with a critical EAD item ([RFC9528] Section 3.8)." |
| 16 | App. B | The large home record has 537 bytes, not 535. 99-byte subject names give 535. | The test uses 537. | Correct the number. |
| 17 | 3.3, 8.4 | Every reboot skips the rest of an index reservation. With a fixed reservation of 16, four reboots without a verified response use up the 64 indexes above U. | Reserves a third of the remaining indexes, at least 1 and at most 16. | Section 8.4: "The device reserves at most a third of the indexes that remain in the window, at least 1 and at most 16." |
| 18 | 5.4, 8.5 | Retention times of 96 h and 30 days, but no clock that survives a reboot. | The device uses its time of operation from the EID counter. Time without power does not count. The counter jumps ahead by up to 4 h per reboot. | State that a device without a real-time clock measures these times in time of operation. |
| 19 | 5.5, 8.5 | The order rule compares indexes, and each context set has its own indexes. | After a request under CUR was processed, a new request under PREV gets 4.09. | Section 5.5: add this rule for PREV. |
| 20 | App. A | The CDDL of `courier-fetch-args` makes the algorithm and the counter block optional independently. | Rejects one without the other. | CDDL: `? (3 => -65534, 4 => bstr .size 16)`. |
| 21 | 4.4 | No rule for a second WAIT in one session, for WAIT during the consent check, and for END while a sync is in preparation. | The device accepts at most 2 WAIT frames. The gateway sends the second one after the 5 s limit started again. It holds END back during the consent check, the collection time of 100 ms and the syncs after status 2. | Extend rule 3 of Section 4.4 by these three cases. |
| 22 | 4.3 | The NACK reasons have no different reaction. | The device treats all reasons alike. | State that the reason is informative. |
| 23 | 3.3 | No rule for a lost EID counter record. | The device does not start, because it could repeat an EID. | "A device that lost its counter record MUST NOT advertise before it is provisioned again." |
| 24 | 4.6 | The connection budget after a reboot is not stated. | The budget starts full. | State the rule. |
| 25 | 8.5 | No retry time for a refused key update. | The device repeats it after 24 h. | Add the 24 h to Sections 8.5 and 9. |
| 26 | 8.3, 8.5 | A binding has one handshake session. A recovery therefore waits for an unanswered key update, for up to 72 h. A simulator test of the review measured 48 h. | Follows the text. | Section 8.5: "When a recovery condition holds, the device ends a key update session for which it has not received `message_2`, and starts the unprotected handshake." |
| 27 | 8.7 | The text does not say when a claim handshake counts, which result a correct code with an unusable record gets, and how a device without a binding advertises `CLAIM`. | A handshake counts from a verified `message_2`. The unusable record gives result 1. A device without a binding cannot show `CLAIM`. | Define the three cases. For a device without a binding: a fixed hint and a random EID for the claim window. |
| 28 | App. A | Error codes, the responses to `fw-offer` and `fw-control`, an offer during a trial boot and the end of the binding during an update are not defined. | Own error codes. 2.04 for an understood message, 4.09 for a `fw-control` that does not fit the state. An offer during a trial boot of another image is rejected. The end of the binding stops an update that is not installed. The accepted number stays (rule 2). | Define the error codes and the response codes. Add both cases to the rules. Say whether rule 2 includes the end of the binding. |
| 29 | 3.4, 6.4 | `info` has 8 bytes of the EID, Profile L advertises 6. | The gateway compares the tags of both forms. | State that a gateway matches a tag against both forms. |
| 30 | 6.4 | No retry time for status 1. | 60 s, doubling up to 1 h. | Add the times to Sections 6.4 and 9. |
| 31 | 6.4 | No rule for 413 on a request with one item. | The gateway keeps the item and repeats it with the times of a failed sync. | State the rule. |
| 32 | 4.6 | The hold-down names "the same EID". A session can have several EIDs. | Applies the hold-down to all EIDs of the session. | "The hold-down applies to every EID of the session." |
| 33 | 4.6, 6.4 | The limit of 3 counts deliveries, not connections. A device that never accepts the downlink would be woken until the TTL ends. | At most 3 connections per EID for the same downlink. | "A downlink with `wake` causes at most 3 connections per EID." |
| 34 | 6.4 | A sighting interval of 0 is allowed. | The gateway uses at least 60 s. | CDDL: `uint .ge 60`. |
| 35 | 5.1, 5.4, 8.5 | The server may send an unprotected 4.01 when it finds no context. A `kid` is also unknown when its index was processed and the response was deleted. Section 5.4, step 2 requires "no response" for this case. | A processed index inside the window of 64 is found and discarded without a response. An index that left the window cannot be told apart from an unknown context and gets the 4.01. A device with a working binding ignores it. | Section 8.5: "The server MUST NOT send the 4.01 for an index that it holds as processed. For an index below its window it MAY send it." |
| 36 | 8.6 | A gateway can hold a `release` back until the device has bound itself to the server again. | The server ignores a `release` under PREV. | State the rule. |
| 37 | 6.3 | No least value for the downlink budget. | A budget below the size of a message gets no downlink. | State the rule, or CDDL `uint .ge 1152`. |
| 38 | 6.4 | No status for an uplink above the limits of the server. | Status 1. | State the rule. |
| 39 | 3.3, 6.6 | No rule for `age` null. The counter value of a control response as evidence is not mentioned. | `age` null counts as 0, which gives fewer tags. The value of a response is not used as evidence. | State both rules. |
| 40 | 4.3 | The gateway "discards" an uplink outside 4 to 1152 bytes. The frame layer needs ACK or NACK. | NACK 1. | "The gateway sends NACK with reason 1." |
| 41 | 4.6 | With `DATA_READY` and an unknown hint two connect conditions match. | The limits for unknown hints apply. | State the rule. |
| 42 | 6.1 | Every failed consent check is cached, also without Internet access. | The gateway does not cache a check that failed with "offline". The HTTPS adapter reports "offline" while the host has no routable address. | "A check that fails while the gateway has no Internet access is not a failed check." |
| 43 | 6.3 | No rule for a response above the budget of the request. | The gateway drops the rest of the downlinks. | State the rule. |
| 44 | 6.7 | The text covers a full cache, not a full share of one name. | The oldest downlinks of the name go first. Then the gateway refuses the new entry. | State the rule. |
| 45 | 6.2, 6.6 | Only EIDs in the request get tags. Sightings before an offline time may be inside their interval. | The gateway repeats known sightings once before it goes offline. | Section 6.2: allow this repetition. |
| 46 | 3.3, 6.4, 8.3 | A gateway sends a downlink at most 3 times to one EID. `EID_hs` stays the same for a first handshake. After 3 failed deliveries of `message_2`, or 3 deliveries to a copied advertisement, this gateway never sends it again. Without another gateway the device waits up to 72 h. The simulator found the case (seed 104584). | Follows the text. The sweep counts the case. | Section 6.4: count the 3 deliveries per EID and hour for a downlink with key 5, or exclude the response to an unprotected `message_1` from the limit. |
| 47 | 4.6 | "It cannot [take an uplink] if every name that it cached for the hint has a failed consent check." A node that presents a failing name with the hint of a genuine server stops connections to devices of that server at this gateway, for 5 min up to 24 h per presentation. A hint collision needs about 2^24 hashes in Profile L and 2^32 in Profile S. | Follows the text. A test fixes the behaviour. | "If every cached name of the hint has a failed check, the gateway treats the hint as unknown and applies the limits for unknown hints." |
| 48 | 8.3 | The server keeps a session "under SHA-256(`message_1`)". With this key alone a registered device can send the `message_1` of another device as its own key update. The unprotected handshake of the other device then gets no `message_2` until its handshake session ends after 72 h. | The key is the kind of the handshake, the device for a key update, and SHA-256(`message_1`). The same `message_1` in another kind or from another device is another session with its own `message_2`. | Section 8.3: "The server keeps the session of an unprotected `message_1` under SHA-256(`message_1`), and the session of a key update under the device and SHA-256(`message_1`). The two kinds never share a session." |
| 49 | 6.3 | The CDDL gives `int` for RSSI, latitude and longitude and `uint` for the accuracy, without a range. | The server drops an optional value outside i16 (RSSI), i32 (coordinates) or u32 (accuracy) and keeps the sighting. | CDDL: `-128..127` for RSSI, `-900000..900000` and `-1800000..1800000` for the coordinates, `uint .le 4294967295` for the accuracy. Or: "A server ignores a value outside these ranges." |
| 50 | 8.2 | `C_R` is "4 random bytes". No rule for a device that receives another length. A `C_R` equal to `C_I` would give both directions of the base context the same Sender ID. | The device discards a `message_2` whose `C_R` has not 4 bytes. | "The device MUST discard a `message_2` whose `C_R` is not a byte string of 4 bytes." |
| 51 | 8.6 | "The device adopts the record" also for a record that names another binding. That record would change the credentials of the other binding. | The credentials of the other binding stay. The device continues with step 5. | State that a record never changes the credentials of another binding. |
| 52 | 5.6 | No rule for a home record with an unusable credential. | The device ignores the record. | State the rule. |
| 53 | 4.5, 8.4 | An application uplink without an active context or without a free index "waits unprotected". Section 4.5 gives it no state. | It does not count as QUEUED for `DATA_READY`. | Add the state to the table of Section 4.5. |
| 54 | 4.4 | An END is void when its sender receives a MSG frame after it. The receiver cannot see that order. | The device treats an END as void while one of its messages has neither ACK nor NACK. | State the rule in this form. |
| 55 | 6.1 | The special-purpose registry does not list the IPv6 space outside 2000::/3, and it lists the NAT64 prefix as reachable. | Addresses outside 2000::/3 are refused. For 64:ff9b::/96 the embedded IPv4 address must pass the filter too. | State both rules in step 2. |
| 56 | 7.3 | No receiver rule for a blob status other than the 4 defined values. | Ends the transfer like "not available". | State the rule. |
| 57 | 5.6, 8.7 | `ctl-up` needs the version of "the home record of this binding". A claim has no binding. | The device sends 0. | State the rule. |
| 58 | 8.5 | "20 uplinks that got an ACK" does not say whether an uplink with several ACKs counts once. | Counts once. | "Each uplink counts once." |
| 59 | 6.4 | A downlink is limited to devices that list the name in `info`. The advertisement has only the hint. | A `wake` flag counts only if the advertised hint fits the name of the downlink. | State the rule in Section 4.6. |
| 60 | 6, 8.8 | No requirement for the server against connections that send no complete request. | The front end has time limits and connection limits (Section 3.4). | Section 8.8: "A server SHOULD limit the time for a request and the connections per source prefix." |
| 61 | App. A | Rule 4 keeps an image in trial for at least 96 h. A bootloader that reverts an unconfirmed image at the next reset (MCUboot test upgrade) cannot keep a trial across a reset. | The Zephyr port confirms the image to MCUboot after the local test. A return is not possible after that. The device rejects an offer with a server check (key 4) with the error -9 (`Application::fw_can_restore`). | State that the device confirms the image to the bootloader after the local test (rule 3), and that rule 4 is a restore that the application requests. Or limit rule 4 to bootloaders that support it. |
| 62 | App. A | The error codes of `fw-status` are not defined (gap 28). Two implementations choose different values, and a server cannot read the status of a foreign device. | `courier-device` sends -1 to -9, `courier-suit` -20 to -26 (`docs/zephyr.md` 7.5). | Define the codes in Appendix A. Add: storage fault, cancelled by the server, supply too low, no return after the confirmation. |
| 63 | App. A | The manifest structure is not fixed: command sequences, component identifier, reporting policy, `kid`, and the input of the digest ("bstr-wrapped manifest" in the draft). Two processors can both follow Appendix A and reject each other's manifests. | One structure, `docs/zephyr.md` 7.3. Everything else is rejected. The digest input is the manifest with the head of its byte string; examples 0 and 1 of draft 38 confirm it. The tag 107 of the envelope is optional. | Add the CDDL of the structure, the digest input, the rule for the tag and a test vector to Appendix A. Vectors: `crates/courier-suit/tests/vectors/`. |
| 64 | 3.3 | "When `n` changes, the device MUST change its address." No rule for a change at other times. The Zephyr host creates a new non-resolvable address at every start of advertising. | The address changes when `n` changes, and also after each connection and each change between connectable and non-connectable advertising. | "The device MAY change the address more often." |
| 65 | App. A, 5.1 | "An offer with a content key is about 332 bytes and fits one message." No limit for the envelope. A device with the minimum message limit of 512 bytes cannot take an offer with a larger envelope, and block-wise transfer is not implemented. | The largest envelope of the structure has 343 bytes (`courier_suit::ENVELOPE_MAX`). The offer with it is a message of 424 bytes. | State the structure and its largest size (343 bytes). Block-wise transfer is then not necessary for this profile. |
| 66 | App. A | Rule 3 does not cover a power loss around the trial boot. (a) Between the stored state "trial boot" and the hand-over to the bootloader the old image starts in the state "trial boot". (b) After a rollback by the bootloader the old image also starts in this state. In both cases the old image could report its own local test and confirm a sequence number that does not run. (c) If the device records "confirmed" before the bootloader knows it, a power loss leaves the new number with the old image. | `Application::fw_new_image_runs` tells which image runs. (a) The device installs once more. (b) It reports state 7. For (c) the bootloader is told first, then `fw_trial_result`. Without the function (default) the product has this duty. | Rule 3: "The device MUST confirm an update only while the image of the manifest runs. It makes the image permanent before it raises the confirmed number." |
| 67 | App. A | Rule 8 does not say when a new author key becomes valid and when an old one ends. | The keys are part of the image. A new key is valid while the new image runs, also in the trial boot. An old key ends with the first image that does not contain it. A device that misses updates trusts a revoked key until it gets such an image. | State both points of time. Add that a manifest of a revoked key with a higher sequence number is still accepted by a device that has not updated. |
| 68 | 6.4 | A request for a device without a session waits until the gateway reports the next sighting. The default interval of 900 s delays a request by up to 15 minutes, although the device is near a gateway that is online. | The demo server asks for 60 s, the least value that the gateway accepts. A request then takes up to about 2 minutes, with the hold-down of 60 s. | Let the server announce waiting downlinks to a gateway that reported the EID within the interval, for example in the answer of a long poll. Solved by Section 6.8. |
| 69 | 4.2 | No statement about the flow control on the device. A unit of 4096 bytes arrives as 18 frames in Write Without Response. A device whose receive queue has fewer entries loses a frame and ends the session. | The Zephyr port blocks the receive callback of the Bluetooth host for up to 2 s. The link layer then slows the gateway. | "A device MUST use the flow control of the link layer when it cannot take a frame." |
| 70 | App. A | Rule 3 gives the trial boot no time limit and does not cover an image that fails before the protocol stack runs. (a) Such an image cannot report a failed test, and with a bootloader that reverts at the next reset it stays until somebody removes the power. (b) After a revert the previous image is in the state "trial boot". If its record of the rollback is not written, its own local test must not confirm the new sequence number. | (a) The Zephyr port starts a timer before `main()` if MCUboot runs the image for a trial. It resets the device 30 s after the time for the local test (default 300 s). An optional hardware watchdog does the same 30 s later. (b) `courier-device` refuses `Passed` in a boot in which the image check found the previous image. | Rule 3: "The device MUST end a trial boot without a result after a time that the product sets, also if the new image does not start the protocol stack. Only the new image can report a passed test." |
