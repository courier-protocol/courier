# Courier specification: open issues

This file lists the known issues in [`spec.md`](spec.md). Line numbers
refer to `spec.md` at commit `465b351`.

## Status after the revision of 2026-12-23

`spec.md` was rewritten after these issues were recorded. The issue
texts in sections A to E and N are unchanged. Their line numbers and
section numbers refer to the old `spec.md` at commit `465b351`, not to
the current file. The table gives the status of each issue. Its section
numbers refer to the current `spec.md`. Section R at the end lists the
issues that remain.

The edition of December 2026 gave `spec.md` the layout of an RFC. It
kept the section numbers and changed no rule. The sections "Drawbacks",
"Alternatives" and "Unresolved questions" are now in
[`docs/rationale.md`](docs/rationale.md).

- **Resolved:** the current spec contains a fix.
- **Obsolete:** the design element with the defect no longer exists.
- **Open:** the issue remains, completely or in part.

| ID | Status | Current section | Note |
|----|--------|-----------------|------|
| A-01 | Resolved | 4.1 | Legacy `ADV_IND` without scan response. |
| A-02 | Resolved | 3.5, 6.4 | `msg-id` is a hash of the message. |
| A-03 | Resolved | 5.4 | Response cache in the server. |
| A-04 | Obsolete | 4.4, 6.4 | One forwarding path. |
| A-05 | Obsolete | 6.4, 6.6 | A response is a downlink. |
| A-06 | Resolved | 4.5, 4.6 | HANDED-OFF state, re-offer timer, connection budget. |
| A-07 | Obsolete | 5.1, 6 | No UDP hop, no Message ID. |
| A-08 | Resolved | 6.3, 10 | Location-Info removed. |
| B-01 | Resolved | 6.1 | Consent check with Web PKI. |
| B-02 | Resolved | 3.1, 3.3, 4.1 | Hint and rotating EID. |
| B-03 | Resolved | 3.1, 6.1 | Name from the device, DNS, no registry. |
| B-04 | Resolved | 3.3, 6.6 | Sighting-triggered downlinks, tags, `msg-id` addressing. |
| B-05 | Open | 6.6, 8.8 | Limited. Real-time relay of an advertisement stays possible. See R-02. |
| B-06 | Resolved | 3.2, 4.3 | Bindings with separate contexts. |
| C-01 | Resolved | 6, 6.6 | No gateway identity or authentication. |
| C-02 | Resolved | 5.3 | Only a verified OSCORE response completes a downlink. |
| C-03 | Resolved | 6 | TLS 1.3. |
| C-04 | Open | 5.5, 8.8 | Limited by Echo and by execution in index order. See R-09. |
| C-05 | Resolved | 8.4 | Index reservation in non-volatile memory. |
| C-06 | Resolved | 8.4 | Defined windows. |
| C-07 | Open | 4.6, 8.8 | Limited by the connection budget. See R-03. |
| C-08 | Resolved | 6.7 | Cache shares per server name. |
| C-09 | Resolved | 5.1, 8.5 | See R-04 for the remaining effect of a forged 4.01. |
| D-01 | Resolved | 4.6, 6.4 | One `wake` flag. |
| D-02 | Resolved | 4.3, 5.1, 7 | Size limit, segmentation, blob transfer. |
| D-03 | Obsolete | 5.3, 6.5 | |
| D-04 | Resolved | 4.5 | Complete state tables. |
| D-05 | Open | `docs/rationale.md` 2 | Left open on purpose. Incentives are outside the protocol. |
| D-06 | Resolved | 6.5 | Relay between gateways is excluded. |
| E-01 | Obsolete | 2.1 | Section rewritten. |
| E-02 | Obsolete | 5.2 | Section rewritten. |
| E-03 | Obsolete | 4.3 | Text removed. |
| E-04 | Resolved | 4.1, 4.2 | |
| E-05 | Resolved | 5.5 | |
| E-06 | Resolved | 11 | |
| E-07 | Resolved | 2.4 | |
| E-08 | Resolved | 4.6 | Requirement removed. |
| N-01 | Resolved | 8.4, 8.9 | New mechanism, needs review. See R-01. |
| N-02 | Resolved | 5.4, 8.4 | Response cache in the device. |
| N-03 | Resolved | 5.1, 8.2, 8.3 | |
| N-04 | Resolved | 6.4, 6.6 | Response addressed by `msg-id`. |
| N-05 | Obsolete | 10 | Location-Info removed. |
| N-06 | Resolved | 4.4 | Session limit of 30 s. |
| N-07 | Resolved | 5.1, 5.2 | |
| N-08 | Resolved | 4.1 | |
| N-09 | Obsolete | 3.3 | No address cache. |
| N-10 | Obsolete | 6.3 | Envelopes removed. |
| N-11 | Resolved | 6.2, 6.4 | |
| N-12 | Resolved | 4.4 | END rules. |
| N-13 | Resolved | 8.5 | Key update by EDHOC. |
| N-14 | Obsolete | 6 | One path. |
| N-15 | Resolved | 6.3 | `age`, untrusted. |
| N-16 | Resolved | 5.6, 8.6, 8.7 | Home record and local claim. |
| N-17 | Resolved | 2.1 | |
| N-18 | Resolved | 4.2, 7.3 | |
| N-19 | Obsolete | 3.1 | No URI on the BLE hop. |
| N-20 | Resolved | 4.6 | |
| N-21 | Resolved | 6.3, 8.9 | |
| N-22 | Resolved | `docs/rationale.md` 3 | |
| N-23 | Resolved | 11 | |

## Design assumptions

The issues below use these design goals as the baseline:

- Courier is an open-source alternative to Golioth Pouch. It has no
  central vendor cloud. Many independent servers can exist.
- Gateways are permissionless. Anyone can run a gateway. A gateway is
  untrusted and only forwards traffic.
- Delivery uses a swarm. Gateways act independently on local rules.
  Redundancy between gateways compensates for lost or dropped messages.
- Only the device and its server are trusted. All trust comes from
  end-to-end OSCORE protection.

Some parts of the current spec conflict with these assumptions. Section C
lists those parts.

Priorities:

- **P1** The protocol does not work as specified, or a basic security
  property fails.
- **P2** A significant gap or risk. Fix before the first implementation.
- **P3** An inconsistency or editorial error.

---

## A. Protocol does not work as specified

### A-01 Advertising mode does not exist in BLE (P1)

Location: §4.1 (lines 141–160), §4.3 (line 197).

The spec requires extended advertising, the resource URI in the scan
response, and connectable advertising. In BLE 5, an extended advertising
set is either connectable or scannable. It cannot be both. Legacy
`ADV_IND` is connectable and scannable, but its 31-byte limit is too small.
A 128-bit UUID and the example URI in CBOR need approximately 60 bytes.

Proposal: Use a compact advertisement without a scan response (see B-02).
This advertisement fits into legacy `ADV_IND`. Then the BLE 5 requirement
and the active scan (lines 229–237) are not necessary.

### A-02 Uplink messages have no identifier (P1)

Location: §6.2 (line 478), §6.3 (line 513), §6.5 (line 561).

`ack-uplink` contains "uplink message IDs". §6.5 also uses these IDs for
rejected uplinks. `uplink-msg` has no `id` field. The gateway cannot find
out which cached uplinks it can delete.

Proposal: Add a gateway-assigned `id` to `uplink-msg`. Alternatively, use
a hash of `msg` as the identifier.

### A-03 Replay protection blocks the retransmission of lost responses (P1)

Location: §5.5 (lines 396–402, 429–434).

The device retransmits the same OSCORE bytes until it receives a
response. The server accepts the first copy and rejects all later copies
as replays. If the first response is lost, the device never receives a
response. The device stays in ACTIVE state, and gateways connect again
every 60 seconds. In a swarm, N gateways forward the same uplink. Without
a fix, each duplicate causes an error.

Proposal: The server stores the response for each (kid, Partial IV) for a
defined time. For a duplicate request, the server sends the stored
response again. RFC 8613 Section 7.4 permits this.

### A-04 Device and gateway timeouts conflict (P1)

Location: §4.4 (line 243), §5.2 (line 336), §5.3 (lines 362–367).

The device disconnects after 5 seconds of inactivity. The gateway waits up
to 30 seconds for the server response. After a timeout, the gateway must
send the uplink again through sync. The server can already have processed
the uplink, so the sync copy is a replay (see A-03).

Proposal: Remove the rule to send a forwarded uplink again through sync.
If the server does not respond in time, the device retransmits on the next
encounter. A-03 makes this retransmission safe. Align the timeouts, or
define that the immediate path is best-effort only.

### A-05 A deferred response does not fit the downlink procedure (P1)

Location: §5.4 (lines 371–378), §5.5 (lines 424–427), §4.5 (lines 284–289).

The response to a sync-delivered uplink comes back as `pending-msg`. The
downlink procedure expects a response from the device. A device does not
respond to a response, so the gateway waits.

Proposal: Add a field to `pending-msg` that marks the message as a
response. The gateway then does not wait for a notification.
Alternatively, the gateway can check the CoAP code class. That check is
possible because the code is outside the OSCORE ciphertext.

### A-06 ACTIVE state drains the battery during deferred delivery (P1)

Location: §4.3 (lines 185–209).

The device returns to IDLE only after it receives a response for each
uplink. A deferred response can take hours. During this time the device
advertises at 100 ms, and every gateway in range connects once per minute.

Proposal: Add a state "handed off, waiting for response". In this state
the device uses the IDLE interval and offers the uplink again only after a
backoff. Define a global connection budget for the device (see B-07).

### A-07 Message ID and token collisions on the UDP hop (P2)

Location: §5.1 (lines 318–319), §5.2.

The gateway forwards the device bytes unchanged from its own UDP endpoint.
Each device selects its own Message ID and token. Two devices behind one
gateway can use the same Message ID. The server deduplication then
returns the response of one device to the other device. The spec does not
define who retransmits a CON message on the UDP hop.

Proposal: Use one UDP source endpoint per device. Alternatively, let the
gateway rewrite the Message ID, as OSCORE allows (the Message ID is not
protected). Define the retransmission responsibility on the UDP hop.

### A-08 Location-Info conflicts with "MUST NOT modify" (P2)

Location: §5.1 (line 319), §7.1 (lines 572–597).

The gateway must not parse or modify messages. The gateway may also add
the Location-Info option. Adding an option requires parsing the
delta-encoded option list.

Proposal: Remove Location-Info and report location only in sightings.
Alternatively, change §5.1 to permit modification of the outer options
only.

---

## B. Routing and discovery

### B-01 Gateways can be used as a reflector (P1)

Location: §4.5 (lines 255–279), §5.2 (lines 330–334), §6.1 (lines 448–450).

The gateway takes the destination from the advertised URI and from the
addressed envelope. An attacker in BLE range can make a gateway send UDP
to any address and port, including addresses in the gateway LAN. With
permissionless gateways on phones and home routers, the swarm can be used
as a botnet.

Proposal: Add a consent check. Before the first forward to a server, the
gateway requests `/.well-known/courier` and receives a confirmation signed
by the server. The gateway caches the confirmation. Hosts that do not
implement Courier do not respond. The gateway then does not forward.

### B-02 Advertised identifier is too large and enables tracking (P1)

Location: §3.1, §4.1, §8.5 (lines 684–686), Unresolved questions.

The full URI makes the advertisement too large (see A-01). The URI is a
stable identifier. With gateways run by unknown parties, every gateway
operator can track every device. Rotating identifiers are a requirement
in this model, not future work.

Proposal: Use a compact advertisement:

```
Service Data (16-bit UUID if registered, otherwise 128-bit)
  version/flags : 1 byte    "data ready" flag replaces the second UUID
  home-id       : 3-4 bytes routing prefix, cleartext
  ephemeral-id  : 8 bytes   trunc(HMAC(K_eid, time_slot))
```

The gateway uses only `home-id` for routing. Only the home server knows
`K_eid` and can map `ephemeral-id` to a device. Put the service UUID in
the primary advertisement. iOS background scanning filters only on
service UUIDs in the primary advertisement.

### B-03 Server discovery has no defined mechanism (P2)

Location: §6.1 (lines 444–450), Unresolved questions (line 761).

Without an operator, the gateway must find the server from data in the
advertisement. The spec hardcodes `/courier/sync` and derives the server
from the URI.

Proposal: Resolve `home-id` through a public registry, for example DNS
records under a Courier domain. Anyone can register a `home-id`. The
consent check (B-01) prevents registered entries that point at third
parties.

### B-04 Downlinks reach only gateways that saw the device before (P2)

Location: §6.1 (line 452), §6.4 (lines 535–538), Drawbacks (line 726).

The server gives pending messages only to gateways that sighted the
device. These gateways receive the messages only at the next sync
(RECOMMENDED: 900 seconds). A mobile device usually has moved away before
then. An online gateway cannot request messages when it encounters a
device. The server cannot push to gateways behind NAT.

Proposal: Use pull-based local rules:

1. An online gateway that sees a device requests pending messages for its
   `ephemeral-id` immediately.
2. An offline gateway fetches messages in advance at sync for devices it
   saw recently. The server includes the `ephemeral-id` values that are
   valid within the TTL.
3. The server continues to distribute a message until the end-to-end
   acknowledgement arrives (see C-02).

### B-05 Sightings from gateways are not verifiable (P2)

Location: §6.2 (lines 466–488), §8.4 (line 675).

Sybil gateways can report invented sightings. These sightings attract
downlinks and give false locations.

Proposal: The rotating `ephemeral-id` (B-02) gives a weak proof of
proximity. Only a party that received the advertisement within the time
slot knows the value. A relay attack is still possible. Invented
sightings are not.

### B-06 Several OSCORE contexts per device are undefined (P2)

Location: §3.1 (lines 101–103), §4.1 (`alt`, line 148), §4.5 (addressed
uplink), §8.1 (line 611).

`alt` URIs and addressed envelopes to other servers require more than one
OSCORE context per device. §8.1 defines one context with "its server".
§3.1 requires that each kid maps to exactly one URI. The spec does not
define how gateways and servers use `alt`.

Proposal: Remove `alt` and addressed envelopes. The home server forwards
to other backend services. If several servers stay necessary, define one
`home-id` and one context for each server.

---

## C. Trust model for permissionless gateways

### C-01 Gateway authentication conflicts with permissionless gateways (P1)

Location: §3.2 (lines 109–124), §6.5 (line 555), Unresolved questions
(line 757).

The spec requires gateway credentials, a 4.01 response for
unauthenticated gateways, and per-gateway rate limits. Anyone can create
gateway identities at no cost. Per-gateway rate limits therefore do not
work. Gateway credentials sent to a server chosen by an attacker leak
(see B-01).

Proposal: Remove the gateway authentication requirement. Make `gw`
optional and use it only for diagnostics. The server limits per device
(resolved through `ephemeral-id` or kid) and per source IP address. The
server rejects invalid OSCORE messages before it does any expensive work.

### C-02 Gateway-reported delivery is not reliable (P1)

Location: §5.4 (lines 376–377), §6.2 (`delivered`), §6.4 (lines 543–544).

The gateway reports a message as delivered after the BLE write. A
malicious gateway can report false deliveries. A BLE node that copies the
identifier of a device can receive downlinks in place of the device. In
both cases the server stops distribution and the real device does not get
the message.

Proposal: Only the OSCORE-protected device response confirms delivery.
Remove `delivered`, or use it only as a hint that does not stop
distribution.

### C-03 Sync channel has no transport security (P1)

Location: §6 (whole section). Commit `7ae0eea` removed DTLS.

Sightings, locations, and gateway data cross the Internet in clear text.

Proposal: Use DTLS or TLS with server authentication only. Alternatively,
use EDHOC and OSCORE without a gateway credential. Both options protect
against network observers and work with anonymous gateways.

### C-04 Delayed delivery is not handled as an attack (P1)

Location: §8.4 (line 663), §5.5 (TTL).

OSCORE detects replays. It does not prove that a request is fresh. A
gateway can hold back a command, such as "unlock", for days and deliver it
later. Only the untrusted gateway enforces the TTL. The threat table lists
delay only as denial of service.

Proposal: Require a freshness mechanism for requests that cause actions.
Use the Echo option (RFC 9175), or put an expiry time into the protected
payload. Add delayed delivery to the threat table.

### C-05 Sequence number persistence is not required (P1)

Location: §8.1, §8.2.

If the device loses its Sender Sequence Number after a reboot, AES-CCM
nonces repeat. Confidentiality and integrity then fail. The device must
store messages for retransmission, so it must also store the sequence
state.

Proposal: Make the procedure in RFC 8613 Appendix B.1 mandatory.

### C-06 Replay window size is not specified (P2)

Location: §8.1.

Swarm delivery and sync delays of several days reorder messages. With the
RFC 8613 default window of 32, valid messages outside the window are
dropped permanently.

Proposal: Specify a minimum replay window size. Base the value on the
maximum number of messages in transit per device.

### C-07 Malicious gateways can drain the device battery (P2)

Location: §4.4 (lines 239–245), §8.4.

A gateway can connect to a device again and again. The device cannot
recognize individual gateways, because gateways use random addresses.

Proposal: Define a global connection budget for the device, for example
at most N connections per hour. Add the attack to the threat table.

### C-08 Cache flooding evicts valid messages (P2)

Location: §5.5 (lines 417–420).

An attacker can advertise invented identifiers and fill the gateway cache.
FIFO eviction then removes valid messages.

Proposal: Limit the cache per `home-id` and per time slot. Accept cache
entries only for `home-id` values that passed the consent check (B-01).

### C-09 Unprotected error responses are not handled (P3)

Location: §5.3, §8.4.

The server answers a replay with an unprotected 4.01. Gateways forward
this error to the device. Anyone can forge such an error. The spec does
not define how the device handles it.

Proposal: The device ignores unprotected error responses for its pending
uplinks and keeps the uplinks for retransmission.

---

## D. Other gaps

### D-01 Priority 1 has no effect, priority 2 is not defined (P2)

Location: §4.4 (lines 216–219), §6.3 (lines 525–531).

§4.4 already requires a connection on a Presence advertisement when any
downlink is pending. Priority 0 and priority 1 therefore behave the same.
"Increase BLE scan duty cycle" for priority 2 has no measurable value.

Proposal: Define priority 0 as "connect only on Data Ready". Define
measurable gateway behavior for priority 2, or remove it.

### D-02 Message size limits are not addressed (P2)

Location: §4.2 (lines 179–181), §6.2, Unresolved questions (line 763).

ATT long writes are limited to 512 bytes. Notifications are limited to
ATT_MTU - 3. Block-wise transfer must run end to end inside OSCORE. Each
block then needs a separate store-and-forward round trip. A sync request
with many uplinks is larger than one UDP datagram.

Proposal: Define a maximum Courier message size that fits one
notification. Require Block1/Block2 for the sync exchange, or use CoAP
over TCP or WebSockets for sync.

### D-03 Device responses to downlinks always go through sync (P3)

Location: §5.4 (line 378), §5.2.

§5.4 requires the gateway to cache the device response for the next sync,
also when the gateway is online. §5.2 requires direct forwarding when the
gateway is online.

Proposal: Apply §5.2 to device responses.

### D-04 State machine is incomplete (P3)

Location: §4.3 (lines 185–209), §4.4 (line 241).

The state machine has no IDLE -> CONNECTED transition. Devices accept
connections in IDLE state. The target state after a timeout in CONNECTED
state is not defined.

Proposal: Add both transitions.

### D-05 Gateway incentives are not addressed (P3)

Location: Motivation, Drawbacks.

Swarm delivery depends on gateway density. The spec does not say who runs
gateways.

Proposal: Keep incentives outside the protocol. Make sure that phones and
low-cost hardware can act as gateways. Mention possible operating models
(community, SDK in own apps and products) in an informative section.

### D-06 Gateway-to-gateway relay is not scoped (P3)

The spec does not say if offline gateways can pass messages to other
gateways.

Proposal: Exclude gateway-to-gateway relay explicitly. Reference DTN
(Bundle Protocol, RFC 9171) as related work.

---

## E. Editorial

| ID | Location | Issue |
|----|----------|-------|
| E-01 | line 69 | Refers to "Section 8" for store-and-forward. Correct is Section 5.5 and Section 6. |
| E-02 | line 349 | Refers to "Section 4.5 step 4". Correct is step 5. |
| E-03 | line 253 | Leftover text "(unchanged)". |
| E-04 | lines 164–170 | Presence and Data Ready UUIDs are reused as service UUID and characteristic UUID. |
| E-05 | line 767 | OSCORE has no timestamps. Rephrase the clock drift question. |
| E-06 | References | RFC 6690 and RFC 9175 are missing. |
| E-07 | whole spec | Only the scan response has a version field. GATT and sync have none. |
| E-08 | line 226 | "Gateways MUST NOT coordinate" cannot be enforced with anonymous gateways. Remove the requirement. |

---

## N. Additional findings from the review of 2026-12-23

The IDs match the N-xx references in
`research/ble-protocol-comparison.md` (local file, not in Git).

### N-01 `kid` and Partial IV make devices linkable (P1)

Location: §8.5 (lines 678–686). Extends B-02.

OSCORE requests carry `kid` and Partial IV in clear text (RFC 8613).
`kid` is constant and the Partial IV is a counter. A gateway that receives
an uplink can link a device across rotated advertising identifiers. The
`ephemeral-id` from B-02 protects only against passive scanners, not
against gateways.

Proposal: Rotate the OSCORE IDs together with the `ephemeral-id`.
Alternatively, add an outer encryption layer between device and server.

### N-02 Replay protection also blocks lost downlink responses (P1)

Location: §5.4 (lines 371–378), §6.4 (lines 540–541). Related to A-03.

Gateway 1 delivers a downlink and loses the device response. Gateway 2
delivers the same bytes, and the device rejects them as a replay. The
server never receives a confirmation. The statement "rejected without
harm" (line 541) is wrong. C-02 makes this case more important, because
only the device response then confirms delivery.

Proposal: The device stores its response for each Partial IV for a defined
time. For a duplicate request, the device sends the stored response again.

### N-03 EDHOC conflicts with the OSCORE requirement (P1)

Location: §8.1 (line 610), §8.2 (lines 633–640).

All messages between device and server MUST use OSCORE. EDHOC messages
precede the OSCORE context, so this rule forbids them. The spec does not
define the credentials, the cipher suite or the timeout of the handshake
state. It also does not define a handshake in which each message waits for
a sync.

Proposal: Exempt EDHOC messages from the rule in §8.1. Define one
mandatory cipher suite, the credential type and the state timeout. Make
RFC 9528 a normative reference.

### N-04 A late server response is lost in the gateway (P1)

Location: §5.3 (lines 362–367). Related to A-04.

The server responds within 30 seconds, but the device disconnected after
5 seconds. The gateway writes the response only if the device is still
connected. No rule tells the gateway to cache the response. The uplink is
not cached either, because the server did respond. Together with A-03,
the device never receives the acknowledgement.

Proposal: The gateway caches a late response as a downlink and delivers it
on the next encounter. The response cache from A-03 covers the case in
which the device meets a different gateway.

### N-05 Servers discard the Location-Info option (P2)

Location: §7.1 (lines 572–595). Related to A-08.

RFC 8613 Section 4.1 treats an option without defined OSCORE handling as
Class E. The server discards Class E options that it finds outside the
encryption (Section 8.2). The server therefore never reads Location-Info.

Proposal: Remove the option (see A-08). Alternatively, define it as
Class U and state that anyone on the path can forge it.

### N-06 One connection can block a device (P2)

Location: §4.3 (line 199), §4.4 (lines 242–245). Related to C-07.

Advertising stops while a gateway is connected. An attacker can stay
connected and send data before each inactivity timeout. No other gateway
can then reach the device. The spec has no maximum session duration.

Proposal: Define a maximum session duration. Count only valid protocol
progress as activity.

### N-07 A forged response counts as an acknowledgement (P1)

Location: §4.3 (lines 208–209), §5.5 (lines 429–430). Related to C-09.

The device treats "a CoAP response" as the acknowledgement. The spec does
not require a verified OSCORE response. A malicious gateway can write a
forged unprotected 2.04 response. The device then deletes the uplink, and
the data is lost.

Proposal: Only a response that passes OSCORE verification acknowledges an
uplink. The device ignores all other responses.

### N-08 Wrong AD type for a 128-bit UUID (P2)

Location: §4.1 (lines 141–142).

AD type 0x16 is Service Data for a 16-bit UUID. The Presence UUID has 128
bits, which requires AD type 0x21.

Proposal: Use 0x21. If B-02 leads to a registered 16-bit UUID, keep 0x16
and change §9.1.

### N-09 Address type explanation is wrong (P2)

Location: §4.4 (lines 232–237).

The spec says that address types 0x02 and 0x03 identify random private
addresses. In HCI, these values mark identity addresses that the
controller already resolved. Unresolved private addresses appear as 0x01.
The advertising PDU has only one bit for public or random. Gateways that
follow the spec treat rotating addresses as stable.

Proposal: Identify the address subtype from the two most significant bits
of the random address. Alternatively, remove the paragraph if B-02 makes
the address cache unnecessary.

### N-10 `uplink-msg.ep` has two meanings (P2)

Location: §4.5 (lines 278–279), §6.1 (lines 448–450), §6.2 (line 479).

§4.5 stores the destination URI in `ep`. The CDDL defines `ep` as the
device URI. The gateway syncs only with servers from the URIs of sighted
devices. No rule covers a server that appears only in an addressed
envelope.

Proposal: Remove addressed envelopes (see B-06). Alternatively, add a
separate `dst` field and include these servers in the sync rule.

### N-11 Sync does not isolate servers from each other (P2)

Location: §6.1–6.3 (lines 448–523).

The spec does not require the gateway to filter sightings and uplinks per
server. A literal implementation sends the data of one server to another.
The gateway also does not check that `pending.ep` belongs to the
responding server. A hostile server can queue messages for the devices of
other servers.

Proposal: The gateway sends each server only the entries for its own
devices. The gateway discards `pending` entries for devices of other
servers.

### N-12 Phase signalling is incomplete (P2)

Location: §4.5 (lines 269–306).

The spec does not define these cases:

- A device without uplinks sends the empty notification, or omits it.
- An immediate response arrives after the end of the uplink phase.
- The device waits for a response between two notifications, or does not
  wait.

Proposal: Define the message sequence for each case.

### N-13 Key update is required but not defined (P2)

Location: §8.3 (lines 650–651).

Devices MUST support remote key update. The spec defines no resource,
format, activation rule or rollback. A lost response during the update can
lock out the device.

Proposal: Define the update resource and payload. The device keeps the old
context until it receives a message that is protected with the new context.

### N-14 Direct and sync paths have different access control (P2)

Location: §3.2 (lines 119–122), §5.2. Related to C-01.

Sync requires an authenticated gateway. Direct forwarding requires no
authentication. An unauthenticated gateway can therefore already deliver
uplinks, and the sync requirement protects little.

Proposal: Remove gateway authentication on both paths (see C-01).

### N-15 Uplinks have no receipt time (P2)

Location: §6.2 (lines 478–483).

A gateway can hold an uplink for 24 hours. `uplink-msg` has no timestamp.
The server cannot date a reading unless the device adds a time to its
payload.

Proposal: Add an optional receipt time `ts` to `uplink-msg`. State that
the value comes from an untrusted gateway. Devices with a clock put the
time into the protected payload.

### N-16 A device cannot change its server (P2)

Location: §3.1 (lines 87–106), §8.2 (lines 629–631).

The server host and the key are set at manufacturing. If the vendor or the
domain disappears, the device cannot be used. This conflicts with the goal
to avoid vendor lock-in.

Proposal: Define an OSCORE-protected request that changes the server and
the key. Define a local procedure for the owner in case the old server no
longer exists.

### N-17 L2CAP appears only in the diagrams (P3)

Location: Diagram (line 58), README.

The diagrams show "GATT/L2CAP". The design uses only GATT.

Proposal: Remove L2CAP from the diagrams.

### N-18 No minimum MTU is required (P3)

Location: §4.2 (lines 179–181). Related to D-02.

The spec requires no MTU exchange. With the default ATT_MTU of 23 bytes, a
notification holds 20 bytes. Most OSCORE messages are larger.

Proposal: Require an MTU exchange after the connection. Define a minimum
MTU.

### N-19 No maximum URI length (P3)

Location: §4.1 (lines 145–160), §4.5 (lines 255–261).

`ep` and `alt` together can exceed the 254 bytes that §4.1 states. The
length field of the addressed envelope ends at 255 bytes. The spec defines
no limit for either case.

Proposal: Define a maximum URI length. B-02 and B-06 can make this issue
obsolete.

### N-20 Data Ready rule conflicts with the hold-down (P3)

Location: §4.4 (lines 215, 221–223).

The gateway MUST connect on Data Ready. The gateway MUST NOT reconnect
within 60 seconds after an exchange. Both rules apply when a device has
unacknowledged uplinks.

Proposal: State that the hold-down takes precedence.

### N-21 Offline location is both required and optional (P3)

Location: §6.2 (lines 470–473), §7.2 (lines 601–603).

§7.2 says that location data MUST be reported. The CDDL defines the fields
as optional. For phone gateways, the data also reveals the position of the
gateway operator. §8.5 covers only the location of devices.

Proposal: Change the rule to MAY. Add the privacy of gateway operators to
§8.5.

### N-22 "6LoWPAN/Thread" mixes two technologies (P3)

Location: Alternatives (line 742).

IPv6 over BLE is defined in RFC 7668. Thread uses IEEE 802.15.4, not BLE.

Proposal: Refer to IPv6 over BLE (RFC 7668) and remove Thread.

### N-23 Reference and CDDL errors (P3)

Location: Line 259, line 717, line 738.

- The `addressed-uplink` rule is not valid CDDL.
- The date of Core Specification 5.4 is wrong. The publication date is
  January 2023, not December 2023.
- The text cites RFC 7228, but the reference list does not contain it.

Proposal: Describe the envelope as a byte layout. Correct the date. Add
RFC 7228 to the informative references.

---

## R. Open issues after the revision of 2026-12-23

Section numbers in this section refer to the current `spec.md`.

### R-01 New security mechanisms are not reviewed (P1)

Location: §5.4, §8.3, §8.4.

Three mechanisms are not part of a published standard: one OSCORE
context per request, the response cache in front of OSCORE, and the
server rule that keeps an EDHOC session after a failed `message_3`. The
last rule deviates from RFC 9528 Section 5.4.3. The bound of 2^-44 for a
forged combined request is an inference.

Proposal: Get a cryptographic review before the specification is frozen.
Test the derived contexts and the empty Sender ID with an OSCORE library.

### R-02 Tags let a gateway recognize a device for up to 24 h (P2)

Location: §6.6, §8.9. Remainder of B-05.

A party that heard a device gets tags for up to 24 h if a downlink is
pending and the server allows offline delivery. A party that hears the
device again in this time can ask for a further copy. A real-time relay
of an advertisement also stays possible.

Proposal: Decide the default of the per-device setting (on or off).
Measure how often the offline path is necessary.

### R-03 A gateway that stays near a device controls its availability (P2)

Location: §4.5, §4.6, §8.8. Remainder of C-07.

Such a gateway can send ACK for every uplink and drop it, and it can
take every connection token. The protocol limits the energy and the
re-offer time (1 h). It does not prevent the loss of service.

Proposal: None inside the protocol. State the limit to users.

### R-04 `EID_hs` is constant during an unprotected handshake (P2)

Location: §3.3, §8.5, §8.9.

`EID_hs` does not change for up to 72 h. It also links the rotating EIDs
of the other entries of the device, because all entries use one BLE
address. A gateway that is the only contact of a device for 24 h can
start a recovery with a forged 4.01 and so cause this state.

Proposal: Use a separate BLE address per entry where the controller
allows it. Complete first handshakes before deployment.

### R-05 Pending handshake sessions can be evicted (P2)

Location: §8.3.

An attacker with many source addresses, or behind the same address
prefix as honest gateways, can evict pending sessions of first
handshakes. A device then waits 24 h before it starts a new session.

Proposal: Evaluate a stateless `message_2` on the server (session state
in an encrypted cookie).

### R-06 A BLE node can use up the discovery limits of a gateway (P2)

Location: §4.6, §6.1, §8.8.

A node that presents many server names uses up the limits for new names
and unknown hints of the gateways near it. These gateways learn no other
new server for up to 1 h.

Proposal: Test the limits in a field trial. Evaluate a limit per BLE
address and signal strength.

### R-07 A recorded downlink request identifies its target (P3)

Location: §5.4, §8.4, §8.9.

A party that recorded a downlink request can send it to devices later.
Only the target answers. The test works for 96 h after processing, and
for an unprocessed request until its index leaves the window.

Proposal: None in version 1.

### R-08 A BLE node can load a Courier server through gateways (P3)

Location: §6.7, §7.5, §8.8.

Invalid uplinks and blob requests under the name of a Courier server
cause requests of honest gateways to this server. The server can then
throttle the address of an honest gateway.

Proposal: Test the limits per session and per server name.

### R-09 No delay bound without a second exchange (P3)

Location: §5.5. Remainder of C-04.

Echo needs a second exchange and therefore an online gateway for short
lifetimes. A request with an expiry in device time would need a new CoAP
option and a clock report.

Proposal: Evaluate for a later version.

### R-10 No implementation and no measurement (P1)

Location: §9, and Sections 2 and 4 of `docs/rationale.md`.

All timers, limits and windows are derived from assumptions. Open tests:
background scanning on iOS and Android, GATT discovery time, loss of
Write Without Response frames, the EID window, the contact time, and the
energy of EDHOC, of the control request per 24 h and of the re-offer
timer.

Proposal: Build a device, a phone gateway and a server, and measure.

### R-11 Registrations are open (P2)

Location: §10.

The 16-bit service UUID, the well-known URI `courier` and the EDHOC
exporter label are not assigned. Until the UUID is assigned, only
Profile L works, and Profile L is not for products.

Proposal: Request the three assignments.

### R-12 A stolen server key cannot be replaced without device contact (P2)

Location: §8.6, §8.8.

A new `CRED_R` reaches a device only in a home record from the current
server. An attacker with the server key can send a home record as well.

Proposal: Evaluate an offline recovery key that signs home records.

### R-13 The SUIT profile depends on unpublished documents (P3)

Location: Appendix A.

draft-ietf-suit-manifest-38 and draft-ietf-suit-mti-23 are in the RFC
Editor queue and have no RFC number on 2026-12-23.

Proposal: Update the references when the RFCs are published. Then decide
if the profile moves to its own document.

### R-14 The local claim has two limits (P3)

Location: §8.7.

A BLE node near the device can use up the 3 handshakes of a claim
window. The claim code does not change after a claim, so a previous
owner with the code and physical access can claim the device again.

Proposal: Evaluate a new claim code that the tool sets during the claim.

### R-15 The ranging profile is not implemented (P2)

Location: Appendix C.

Channel Sounding needs an encrypted link, so the profile adds a pairing
without bonding for each session. It is not tested if phones permit this
without a dialog, and if pairing and measurement are fast enough for a
passing gateway. No energy and no accuracy was measured. The device
must support Bluetooth 6.0.

Proposal: Build the profile with two nRF54L15 boards first. Then test a
phone with Channel Sounding as the gateway.

### R-16 Phones cannot find Profile L in the background (P1, solution under test)

Location: §4.1, §4.6.

Profile L has no list of service UUIDs, and iOS filters by this list in the
background. A device with a QUEUED uplink now also sends the wake
advertisement, which has only this list. The gateway reads the entries from
the info message after the connection.

First observation on 2026-12-26 with an iPhone 14 Pro and a Thingy:53: with
the app in the background the phone carried all measurements for ten
minutes. A development connection to the phone was active in this time.

Open: a locked phone without a development connection, the delay, other phone models, a phone that moves past a device, several devices
at the same time, and a new start of the app by the system.

### R-17 The location rules per server are not measured (P2)

Location: §6.2, §6.3, §8.9.

A gateway sets the precision of its location for each server. It sends a
location only if it measured the position at most 30 s before or after it
received the EID. It measures at most once per session. The rules are specified and implemented in
courier-gateway. They are not measured with a phone.

The rule of 30 s permits an error. A gateway in a vehicle moves several
hundred metres in this time, and the accuracy does not include this
distance. A gateway can also state an age that is too low, and a server
cannot detect this.

Proposal: Measure the time from the reception of an EID to the position on
phones, in the foreground and in the background. Then decide if the
accuracy must include the speed of the gateway.

### R-18 The time of 5 s in Section 6.8 is not measured (P2)

Location: §4.6, §6.8 (D-35).

A server gives a new downlink request to one waiting gateway. After 5 s
without a verified response it gives the request to all other waiting
gateways near the device. In the prototype with one gateway and one device
the time from the call to the answer was 4.7 s to 11.5 s. In most cases the
other gateways therefore also get the request and can connect to the
device. Each connection takes a token of the connection budget. A verified
message returns the token only for the session that carried it.

Proposal: Measure two and more gateways near one device. Compare 5 s with
10 s and 15 s: the time to the answer, and the connections without a
message. Consider a wait request that reports a running connection, so that
the server waits longer for an active gateway.

### R-19 The limit of open wait requests per source address (P2)

Location: §6.8 (D-34).

Many gateways of one operator can be behind one NAT address. An attacker can
have many addresses. A limit per address is too strict for the first case and
does not stop the second. A gateway has no identity, so the server cannot
distinguish the two cases. A refused gateway works as without wait.

Proposal: State a least value for the limit per address. Consider places that
only a request with at least one resolved EID can use, because an attacker
must have received such an EID.

### R-20 A wait request reports the presence of devices more often (P2)

Location: §6.8, §8.9.

A sync reports an EID once per sighting interval. A wait request follows each
change of the EIDs near the gateway. The server thus learns the time of a
change of the EIDs with an accuracy of some seconds. This applies also to a
server whose hint equals that of another server.

Proposal: Decide if a gateway must limit wait requests to EIDs whose name it
read from `info`. This removes the case of an equal hint, but a gateway must
then connect to each new EID once.
