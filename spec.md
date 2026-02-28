# Courier Protocol

**Feature Name:** courier

**Type:** protocol specification

**Start Date:** 2025-11-22

**Author:** @fschuette

## Summary

Courier tunnels CoAP messages protected by OSCORE over Bluetooth Low
Energy.  Battery-powered IoT devices without IP connectivity communicate
with servers via untrusted gateway intermediaries that periodically
synchronize with the server and opportunistically deliver messages
when encountering devices over BLE.

## Motivation

BLE devices cannot reach Internet services directly.  Existing solutions
use proprietary protocols and trusted gateways, creating vendor lock-in
and security weaknesses when gateways are compromised.

Courier solves this by:
- Using standard protocols (CoAP, OSCORE, CBOR) instead of custom wire formats.
- Treating gateways as untrusted -- OSCORE encryption between device and
  server means a compromised gateway cannot read or forge messages.
- Enabling swarm-based delivery -- multiple gateways carry the same message,
  the first to encounter the device delivers it, even in areas without
  Internet connectivity.

## Detailed design

### 1. Terminology

| Term | Definition |
|------|-----------|
| Device | A BLE peripheral implementing the Courier GATT service that originates or consumes OSCORE-protected CoAP messages. |
| Gateway | A BLE central with IP connectivity that forwards CoAP messages between devices and servers. Has no OSCORE key material. |
| Server | A CoAP endpoint that terminates OSCORE contexts and processes device messages. |
| Uplink | A message from device to server. |
| Downlink | A message from server to device. |
| Sighting | A gateway's record of receiving a BLE advertisement from a device. |
| Sync | A gateway-initiated CoAP exchange with the server to report sightings, deliver cached uplink messages, confirm downlink deliveries, and receive pending downlink messages. |

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" are to be interpreted as described in BCP 14 [RFC2119]
[RFC8174].


### 2. Architecture

```
+--------+      BLE       +----------+     CoAP/UDP     +--------+
| Device | <-----------> | Gateway  | <--------------> | Server |
+--------+   GATT/L2CAP  +----------+                  +--------+
    |                                                       |
    |<------------ OSCORE (end-to-end) ------------------->|
```

The gateway is a transparent forwarder.  It reads opaque CoAP bytes from
BLE and sends them to the server over UDP, and vice versa.  OSCORE
encryption between device and server ensures the gateway can neither read
nor modify message payloads.

When a gateway lacks Internet connectivity during a BLE encounter, it
caches messages and delivers them during the next sync (Section 8).

**Trust model:**

- **Trusted:** Device (has OSCORE context), Server (has OSCORE context).
- **Untrusted:** Gateway -- MUST NOT possess OSCORE key material.  MAY
  observe metadata, delay, drop, or reorder messages.

**Security properties (provided by OSCORE):**

- Confidentiality: gateway cannot read payloads.
- Integrity: gateway cannot modify messages undetected.
- Authenticity: server verifies device identity.
- Replay protection: OSCORE sequence numbers.


### 3. Identifiers

#### 3.1. Device Identifier

Each device is identified by a CoAP resource URI, advertised in BLE
scan response data (Section 4.1).  The resource URI MUST be a valid
CoAP URI per [RFC7252] Section 6.  The authority component (host and
port) identifies the server; the path component identifies the device
within that server.

Example: `coap://iot.example.com/d/a1b2c3d4`

The resource URI is the canonical device identifier in all protocol
interactions: sync sighting reports, pending message targeting, and
uplink forwarding.

The server associates each resource URI with an OSCORE security context.
The OSCORE Sender ID (`kid`) in incoming messages MUST map to exactly
one resource URI in the server's context store.

Resource URIs MUST be stable across device reboots.  Devices MUST NOT
change their resource URI without re-provisioning.


#### 3.2. Gateway Identifier

Each gateway is identified by a gateway-id: an opaque string assigned
during out-of-band provisioning.  Format and provisioning are outside
the scope of this document.

```cddl
gateway-id = tstr .size (1..64)
```

Gateways MUST present credentials when communicating with the server.
The authentication mechanism (e.g., pre-shared tokens, certificate-based
mutual authentication) is outside the scope of this document.  Servers MUST reject sync
requests from unauthenticated gateways with 4.01 (Unauthorized).

Servers SHOULD implement per-gateway rate limiting on the sync endpoint.


### 4. BLE Transport

#### 4.1. Service Discovery

Devices advertise using the following 128-bit custom UUIDs:

| UUID | Short name | Purpose |
|------|-----------|---------|
| `c616955a-b6d2-418a-b730-52c9e8818982` | Presence | Idle advertisement — device is alive |
| `6618bec3-cc2b-4b70-a36a-a9809677fdec` | Data Ready | Device has uplink data to send |

The remainder of this document refers to these UUIDs by their short
names (Presence, Data Ready).

Devices MUST include their resource URI in the Scan Response packet
using the Service Data AD Type (0x16) associated with the Presence UUID.
The Service Data value is CBOR [RFC8949] encoded:

```cddl
scan-response-data = {
  ep:    tstr,            ; CoAP resource URI [RFC7252] Section 6
  ? alt: [+ tstr],        ; Alternate resource URIs
  ? v:   uint .default 1  ; Protocol version
}
```

Example (CBOR diagnostic notation):

```
{ "ep": "coap://iot.example.com/d/a1b2c3d4", "v": 1 }
```

Implementations MUST use BLE 5.x extended advertising [BLE5.4], which
supports up to 254 bytes per AD structure.  BLE 4.x is not supported.

#### 4.2. GATT Service

Service UUID: `c616955a-b6d2-418a-b730-52c9e8818982` (Presence).

**Characteristic: CoAP Transfer**

| Property | Value |
|----------|-------|
| UUID | `6618bec3-cc2b-4b70-a36a-a9809677fdec` |
| Properties | Write, Notify |
| Descriptors | Client Characteristic Configuration (CCCD) |

- Gateway writes downlink CoAP messages using **Write Requests** (ATT
  Write Request, with response).
- Device sends uplink CoAP messages via **GATT Notifications**.
- Gateway MUST subscribe to notifications by writing 0x0001 to the CCCD
  before initiating any message exchange.
- If a CoAP message exceeds ATT_MTU - 3 bytes, the sender MUST use ATT
  Prepare Write / Execute Write (long writes) for writes, or CoAP
  Block-Wise transfer [RFC7959] for either direction.

#### 4.3. Advertising States

Devices MUST implement the following state machine:

```
  +------+  data available  +--------+  connection  +-----------+
  | IDLE |---------------->| ACTIVE |------------->| CONNECTED |
  +------+                 +--------+              +-----------+
     ^                          ^                       |
     +--- all uplinks ack'd ----+---- uplinks unack'd --+
```

| State | Advertising | Interval | Connectable | Exit condition |
|-------|------------|----------|-------------|----------------|
| IDLE | Presence | 2000-10000ms (REC: 2000ms) | Yes | Uplink data available |
| ACTIVE | Data Ready | 100-1000ms (REC: 100ms) | Yes | Gateway connects |
| CONNECTED | Suspended | -- | -- | Exchange complete or timeout |

Transitions:

- IDLE -> ACTIVE: uplink data becomes available.
- ACTIVE -> CONNECTED: gateway connects.
- CONNECTED -> ACTIVE: exchange complete, unacknowledged uplinks remain; device
  resumes Data Ready advertising so other gateways may independently retrieve
  the message (swarm delivery).
- CONNECTED -> IDLE: exchange complete, all pending uplinks acknowledged (device
  received a CoAP response for each pending uplink).

#### 4.4. Connection Management

**Gateway behavior on discovering a Courier device:**

- **Data Ready:** gateway MUST connect and read uplink messages.
- **Presence:** gateway MUST check its local cache for
  pending downlink messages for this device.  If messages exist, the
  gateway MUST connect and deliver them.  If none exist, the gateway
  MUST NOT connect.  In either case, the gateway MUST record a sighting.

After completing a message exchange with a device, a gateway MUST NOT
reconnect to that device for a short window (RECOMMENDED: 60 seconds)
unless new downlink messages have arrived for it since the last exchange.
This prevents redundant connections from the same gateway while
permitting other gateways to independently retrieve the same uplink for
swarm delivery.  Gateways MUST NOT coordinate to suppress each other's
connections; each gateway acts independently.

Resolving a device's resource URI requires an active scan (SCAN_REQ /
SCAN_RSP), which costs device battery.  Implementations MAY cache the
mapping from BLE address to resource URI to avoid repeated active scans
for already-known devices.  Note that devices using BLE privacy
(Resolvable Private Addresses) rotate their address periodically
(default 15 minutes per [BLE5.4]), which invalidates cached mappings.
Gateways can detect this from the BLE address type field in the
advertisement PDU: public (0x00) and random static (0x01) addresses are
stable, while random private addresses (0x02, 0x03) are not.

**Device behavior:**

- Device MUST accept incoming connections while in IDLE or ACTIVE state.
- To conserve battery, devices SHOULD disconnect after a configurable
  inactivity timeout (RECOMMENDED: 5 seconds after the last message
  exchange) and SHOULD implement exponential backoff for reconnection
  attempts (RECOMMENDED: starting at 1 second, maximum 60 seconds).

#### 4.5. Message Exchange

**Uplink notification format:**

A GATT notification from the device is one of:

- **Empty** (0 bytes) — end-of-uplink-phase signal (unchanged).
- **Raw CoAP notification** — first byte in 0x40–0x7F; delivered to `ep`.
- **Addressed uplink** — first byte `0x01`, followed by a 1-byte URI length,
  followed by the destination URI (UTF-8), followed by the OSCORE-protected CoAP bytes.

```
addressed-uplink = h'01' uri-len:uint8 uri:bstr coap-bytes:bstr
                   ; where len(uri) == uri-len, uri-len >= 1
```

The discriminator `0x01` is unambiguous: valid CoAP headers always start in
0x40–0x7F (version bits = `01b`), and an empty payload signals end-of-phase.

Devices MUST use raw CoAP (not an addressed envelope) when the destination is
`ep`.  Gateways MUST accept both forms in the same session.

**Uplink (device to server):**

1. Gateway subscribes to notifications (CCCD = 0x0001).
2. Device sends uplink notification (raw CoAP or addressed envelope).
3. Gateway resolves destination:
   - Raw CoAP: destination is `ep`.
   - Addressed envelope: destination is the URI embedded in the envelope;
     gateway strips the `0x01`, `uri_len`, and URI bytes; the remaining
     bytes are the CoAP message.
4. Gateway forwards CoAP bytes to resolved URI (Section 5.2) or caches with
   resolved URI as `uplink-msg.ep` (Section 5.5).
5. If the gateway received a server response, it writes it to CoAP Transfer.
6. Repeat from step 2 if device has additional messages.
7. Device sends empty notification (end-of-phase).

**Downlink (server to device):**

1. Gateway writes cached downlink message to CoAP Transfer.
2. Device processes message, sends response via Notification.
3. If the gateway has additional messages, repeat from step 1.
4. Gateway writes an empty payload (end-of-phase).

**Combined exchange:** uplink phase SHOULD complete first, followed by
downlink.  A typical combined exchange:

```
Gateway connects, subscribes (CCCD = 0x0001)
Device  ──[CoAP msg]──>  Gateway          uplink
Device  ──[CoAP msg]──>  Gateway          uplink
Device  ──[empty]──────>  Gateway          end of uplink phase
Gateway ──[CoAP msg]──>  Device           downlink
Gateway ──[empty]──────>  Device           end of downlink phase
Device disconnects
```

**End-of-exchange:** after both phases complete, the device SHOULD
disconnect.  If neither side sends a message within the inactivity
timeout (Section 4.4), the device MUST disconnect as a fallback.


### 5. CoAP Message Handling

#### 5.1. Message Encapsulation

CoAP messages are transmitted as unmodified [RFC7252] byte sequences
over the GATT characteristic (Section 4.2).  OSCORE protection
[RFC8613] MUST be applied by the device before transmission and
validated by the server upon receipt.

Gateways MUST treat CoAP messages as opaque byte sequences.  Gateways
MUST NOT parse, modify, or generate OSCORE-protected content.

When an uplink is received as an addressed envelope (Section 4.5), the
gateway strips the envelope header (marker byte, length byte, and URI)
before forwarding or caching.  The remaining bytes are the
OSCORE-protected CoAP message and remain opaque to the gateway.

#### 5.2. Uplink Forwarding

When a gateway receives an uplink message and has Internet connectivity:

1. Determine the forwarding URI: for raw CoAP notifications use `ep`; for
   addressed uplink envelopes use the URI extracted from the envelope
   (Section 4.5).  Extract the server address from that URI.
2. Optionally add a Location-Info option (Section 7.1).
3. Forward the CoAP message via UDP.
4. Preserve the CoAP Token to correlate the server's response.
5. Wait for response with timeout (RECOMMENDED: 30 seconds).

If forwarding fails or times out, the gateway MUST cache the message
for delivery during the next sync (Section 5.5).


#### 5.3. Uplink Response Delivery

A server's response to an uplink request MAY reach the device via one of
two paths:

- **Immediate:** the forwarding gateway receives the server's CoAP
  response during the same BLE connection and writes it to the CoAP
  Transfer characteristic (Section 4.5 step 4).
- **Deferred:** the gateway delivers the uplink via sync (Section 6.2),
  and the server returns its response as a pending downlink message
  (Section 6.3).  The delivering gateway MAY differ from the one that
  originally received the uplink.

Which path is taken depends on gateway connectivity and server
responsiveness; neither is guaranteed for any given uplink.

Devices MUST support both paths.  A device MUST NOT assume that a
response will arrive during the BLE connection in which the uplink was
sent.

Gateways MUST support both paths.  When the server responds within
the forwarding timeout (Section 5.2), the gateway MUST write the
response to the device during the same connection if the device is still
connected.  When the server does not respond in time, or the gateway
is offline, the gateway MUST cache the uplink for sync delivery
(Section 5.5).

#### 5.4. Downlink Delivery

When a gateway has a cached downlink message and connects to the target
device:

1. Write the OSCORE-protected CoAP message to CoAP Transfer.
2. Read the device's response via Notification.
3. Record the message-id as delivered.
4. Report delivery during the next sync (Section 6.2).
5. Cache the device's response for uplink delivery during the next sync.

#### 5.5. Store-and-Forward

Gateways MUST implement persistent message caching.

CoAP transport timing parameters ([RFC7252] Section 4.8.2) -- including
EXCHANGE_LIFETIME, retransmission backoff, and Message ID reuse windows
-- apply only to the gateway-server UDP hop, not to cached messages.
A cached message is not part of a live CoAP exchange; it is an opaque
byte sequence held in the gateway's buffer.  When the gateway eventually
forwards a cached uplink via UDP, the server receives the Message ID
for the first time and processes it as a new exchange.  When the gateway
delivers a cached uplink via sync (Section 6), the encapsulated CoAP
message is CBOR payload inside the sync request and does not participate
in CoAP transport-layer processing at all.  Cache validity is governed
exclusively by the Courier TTLs defined below.

Devices that retransmit an uplink on subsequent gateway encounters
(see below) MUST send the same OSCORE-protected bytes -- that is,
the same Partial IV and ciphertext -- so that duplicate deliveries
by multiple gateways are rejected by the server's OSCORE replay window.
Re-encrypting the same plaintext with a new Partial IV would produce a
distinct OSCORE message that the server cannot distinguish from a new
request.

**Uplink cache:**
- Messages received from devices when the gateway lacks Internet
  connectivity MUST be stored and forwarded via sync (Section 6).
- Uplink cache TTL: RECOMMENDED 24 hours.

**Downlink cache:**
- Messages received from the server via sync MUST be stored until
  delivered to the device or TTL expires.
- Downlink cache TTL: as specified by the server in the pending message
  (Section 6.3).

**Cache management:**
- Gateways MUST discard messages whose TTL has expired.
- Gateways SHOULD use FIFO eviction when storage is exhausted.
- Gateways SHOULD persist the cache across restarts.
- Gateways SHOULD enforce per-device limits (RECOMMENDED: 10 messages
  per device) to prevent resource exhaustion.

**Uplink acknowledgment:**

When a gateway delivers a cached uplink message via sync, the server's
CoAP response is returned to the device as a pending downlink message
(Section 6.3).  This may be delivered by a different gateway than the
one that originally received the uplink.

Devices SHOULD retain unacknowledged uplink messages and retransmit
them on subsequent gateway encounters until a CoAP response is received.
The maximum number of pending uplink messages a device can hold is
constrained by its available storage.  The behavior when this buffer is
full (e.g., drop oldest, reject new messages, overwrite lowest priority)
is implementation-defined.


### 6. Gateway Sync Protocol

#### 6.1. Sync Endpoint

Gateways synchronize by sending a CoAP POST to the server.  The gateway
is always the CoAP client; the server is always the CoAP server.

Resource path: `/courier/sync`

Content-Format: application/cbor (60)

Gateways discover the server address from the resource URIs of sighted
devices.  If a gateway has sighted devices with different server
addresses, it MUST sync with each server independently.

Gateways SHOULD sync at a regular interval (RECOMMENDED: 900 seconds)
and SHOULD sync immediately when Internet connectivity is restored
after an offline period.

#### 6.2. Sync Request

```cddl
sync-request = {
  gw:          gateway-id,
  ? sightings: [* sighting],
  ? uplink:    [* uplink-msg],
  ? delivered: [* tstr]           ; Message IDs delivered to devices
}

sighting = {
  ep:       tstr,                 ; Device resource URI
  ts:       uint,                 ; POSIX time of sighting
  ? rssi:   int,                  ; Signal strength (dBm)
  ? lat:    float32,              ; Gateway latitude (WGS84)
  ? lon:    float32,              ; Gateway longitude (WGS84)
  ? acc:    float32,              ; Position accuracy (meters)
  ? method: location-method
}

location-method = "gnss" / "wifi" / "cell" / "manual"

uplink-msg = {
  ep:     tstr,                   ; Device resource URI
  msg:    bstr,                   ; OSCORE-protected CoAP bytes
  ? lat:  float32,
  ? lon:  float32
}
```

The `sightings` array MUST contain one entry per distinct device seen
since the last successful sync, using the most recent sighting if the
same device was seen multiple times.

Example (CBOR diagnostic notation):

```
{
  "gw": "gateway-abc-001",
  "sightings": [
    { "ep": "coap://iot.example.com/d/a1b2c3d4",
      "ts": 1732290000, "rssi": -65,
      "lat": 50.9375, "lon": 6.9603, "method": "gnss" }
  ],
  "uplink": [
    { "ep": "coap://iot.example.com/d/a1b2c3d4",
      "msg": h'<OSCORE-protected CoAP bytes>' }
  ],
  "delivered": ["msg-00042"]
}
```

#### 6.3. Sync Response

```cddl
sync-response = {
  ? pending:    [* pending-msg],
  ? ack-uplink: [* tstr]         ; Uplink message IDs processed
}

pending-msg = {
  id:         tstr,               ; Server-assigned message ID
  ep:         tstr,               ; Target device resource URI
  msg:        bstr,               ; OSCORE-protected CoAP bytes
  ttl:        uint,               ; Time-to-live (seconds)
  ? priority: uint .default 0    ; 0=normal, 1=high, 2=urgent
}
```

Priority semantics:

| Priority | Meaning | Gateway behavior |
|----------|---------|-----------------|
| 0 (normal) | Deliver opportunistically | Deliver on next encounter |
| 1 (high) | Deliver proactively | Connect even on Presence-only advertisement |
| 2 (urgent) | Deliver ASAP | Increase BLE scan duty cycle |

#### 6.4. Delivery Semantics

The server MAY include the same pending message in sync responses to
multiple gateways that have recently sighted the target device.  This
redundancy increases delivery probability -- the first gateway to
encounter the device delivers the message.

OSCORE replay protection on the device ensures that duplicate deliveries
by multiple gateways are rejected without harm.

When a gateway reports a message-id in `delivered`, the server SHOULD
stop distributing that message.  The server MUST discard pending
messages whose TTL has expired.

#### 6.5. Error Handling

CoAP response codes for the sync endpoint:

| Code | Meaning | Gateway action |
|------|---------|---------------|
| 2.04 Changed | Sync accepted | Process response body |
| 4.00 Bad Request | Malformed request | Fix and retry next interval |
| 4.01 Unauthorized | Not authenticated | Re-authenticate or stop |
| 5.03 Service Unavailable | Server overloaded | Retry after Max-Age |

If the gateway receives a response it cannot parse, it MUST discard the
response body and retry at the next sync interval.

If an uplink message forwarded via sync is rejected by the server
(e.g., invalid OSCORE context), the server MUST include the message
identifier in `ack-uplink` so the gateway discards it.  The server
SHOULD NOT include rejection details to avoid leaking information to
untrusted gateways.


### 7. Location Reporting

#### 7.1. Location-Info CoAP Option

Gateways MAY add a Location-Info CoAP option to uplink messages
forwarded directly (not via sync).

| Number | Name | C | U | N | R | Format |
|--------|------|---|---|---|---|--------|
| TBD | Location-Info | | | x | x | opaque |

C=Critical, U=Unsafe, N=NoCacheKey, R=Repeatable.

The option value is CBOR-encoded:

```cddl
location-info = {
  gw:      tstr,                  ; Gateway identifier
  lat:     float32,               ; Latitude (WGS84)
  lon:     float32,               ; Longitude (WGS84)
  ? acc:   float32,               ; Accuracy (meters)
  ? ts:    uint,                  ; POSIX timestamp
  ? method: location-method
}
```

The Location-Info option is added outside OSCORE protection.  The server
can read it; the device payload remains confidential.

Servers MUST NOT use Location-Info for security decisions.

#### 7.2. Location via Sync

When the gateway is offline during a BLE encounter, location data MUST
be reported via the sighting's `lat`, `lon`, `acc`, and `method` fields
in the next sync request (Section 6.2).


### 8. Security Considerations

#### 8.1. OSCORE Protection

All CoAP messages between devices and servers MUST be protected using
OSCORE [RFC8613].  The OSCORE security context is shared exclusively
between a device and its server.  Gateways MUST NOT possess OSCORE
key material.

OSCORE parameters:

| Parameter | Value |
|-----------|-------|
| AEAD Algorithm | AES-CCM-16-64-128 [RFC9053] |
| HKDF | HKDF-SHA-256 |
| Master Secret | 16 bytes minimum |
| Sender ID | 1-4 bytes |
| Recipient ID | 1-4 bytes |

#### 8.2. Security Context Establishment

**Method 1 -- Pre-Shared Key:**

Device provisioned with Master Secret at manufacturing.  Server stores
same Master Secret associated with device resource URI.  OSCORE context
derived using HKDF per [RFC8613] Section 3.2.

**Method 2 -- EDHOC [RFC9528]:**

Device initiates EDHOC handshake with server.  EDHOC messages tunneled
as CoAP payloads through the gateway.  OSCORE context derived from
completed handshake.  Provides forward secrecy.

Implementations MUST support Method 1.  Implementations SHOULD support
Method 2.

#### 8.3. Key Management

- Devices MUST store the Master Secret in hardware-protected storage
  where available (Secure Element, ARM TrustZone).
- Servers SHOULD support multiple concurrent OSCORE contexts per device
  for seamless key rotation.
- If a device key is compromised, only that device is affected.
- Servers MUST implement a key revocation mechanism.
- Devices MUST support remote key update via an OSCORE-protected CoAP
  request.

#### 8.4. Threat Analysis

**Attacker with control of a gateway:**

| Attack | Result |
|--------|--------|
| Decrypt payloads | Prevented by OSCORE |
| Modify payloads | Detected by OSCORE AEAD |
| Forge device messages | Prevented -- no OSCORE context |
| Observe metadata (size, timing) | Possible |
| Drop/delay/reorder messages | Possible (DoS) |
| Report false location | Possible |
| Replay messages | Mitigated by OSCORE sequence numbers |

**Attacker with BLE proximity:**

| Attack | Result |
|--------|--------|
| Observe advertisements | Possible -- resource URI is visible |
| Connect as fake gateway | Device sends OSCORE messages attacker cannot decrypt |
| Forge downlink messages | Prevented -- no server OSCORE context |

Servers MUST NOT trust gateway-provided information (location, sightings)
for security decisions.

#### 8.5. Privacy Considerations

- **Metadata:** gateways observe resource URIs, message sizes, timing.
  Mitigation: use opaque endpoint paths; pad messages.
- **Location:** gateways report device location via sightings.  Servers
  MUST implement data minimization and retention limits.
- **Correlation:** resource URIs are stable identifiers visible in BLE
  advertisements, enabling cross-gateway tracking.  Mitigation:
  rotating advertised identifiers (future work).


### 9. IANA Considerations

#### 9.1. BLE Service UUIDs

Courier uses 128-bit custom UUIDs (Section 4.1).  No Bluetooth SIG
registration is required.

#### 9.2. CoAP Option Number

Request to add to "CoAP Option Numbers" sub-registry:

| Number | Name | C | U | N | R | Reference |
|--------|------|---|---|---|---|-----------|
| TBD | Location-Info | | | x | x | This document |


### 10. References

#### Normative

- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119.
- **[RFC7252]** Shelby, Z., Hartke, K., and C. Bormann, "The Constrained Application Protocol (CoAP)", RFC 7252.
- **[RFC7959]** Bormann, C. and Z. Shelby, "Block-Wise Transfers in the Constrained Application Protocol (CoAP)", RFC 7959.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174.
- **[RFC8610]** Birkholz, H., Vigano, C., and C. Bormann, "Concise Data Definition Language (CDDL)", RFC 8610.
- **[RFC8613]** Selander, G., Mattsson, J., Palombini, F., and L. Seitz, "Object Security for Constrained RESTful Environments (OSCORE)", RFC 8613.
- **[RFC8949]** Bormann, C. and P. Hoffman, "Concise Binary Object Representation (CBOR)", STD 94, RFC 8949.
- **[RFC9053]** Schaad, J., "CBOR Object Signing and Encryption (COSE): Initial Algorithms", RFC 9053.
- **[BLE5.4]** Bluetooth SIG, "Bluetooth Core Specification Version 5.4", December 2023.

#### Informative

- **[RFC9528]** Selander, G., Preuss Mattsson, J., and F. Palombini, "Ephemeral Diffie-Hellman Over COSE (EDHOC)", RFC 9528.


## Drawbacks

- **Latency:** downlink delivery depends on gateway sync interval
  (default 15 minutes) plus time until a gateway physically encounters
  the device.  This makes Courier unsuitable for real-time control
  applications requiring sub-second latency.
- **Resource URI privacy:** the device's CoAP resource URI is visible
  in BLE advertisements, enabling tracking.  Rotating identifiers would
  add significant complexity to the sync and routing model.
- **Gateway dependency:** devices cannot communicate without at least
  one gateway in BLE range.  In sparse gateway environments, delivery
  may take days or fail entirely.
- **OSCORE on constrained devices:** OSCORE requires AES-CCM and HKDF
  on the device, which may be challenging for the most constrained
  MCUs (Class 0 devices per RFC 7228).

## Alternatives

- **IP over BLE (6LoWPAN/Thread):** gives devices direct IP connectivity,
  eliminating the need for application-layer tunneling.  Requires a
  border router and is unsuitable for intermittent, mobile gateway
  scenarios.
- **MQTT-SN:** lightweight pub/sub designed for constrained networks.
  Requires a trusted gateway (MQTT-SN gateway) and does not provide
  end-to-end encryption through the gateway.
- **Matter:** targets home automation with Thread/Wi-Fi.  Not designed
  for mobile gateway scenarios or wide-area swarm delivery.

## Unresolved questions

- **Rotating device identifiers:** how to rotate the advertised
  resource URI for privacy while maintaining the server's ability to
  correlate sightings and route downlink messages.
- **Gateway authentication:** the specific mechanism for authenticating
  gateways to the server is left out of scope.  A concrete
  recommendation (e.g., OAuth2 client credentials) would
  improve interoperability.
- **Sync endpoint discovery:** `/courier/sync` is hardcoded.  Should
  gateways discover the sync path via `/.well-known/core` [RFC6690]?
- **Large message fragmentation:** the interaction between CoAP
  Block-Wise transfer and BLE ATT long writes needs implementation
  experience to validate.
- **Offline clock drift:** devices without a real-time clock cannot
  produce meaningful OSCORE timestamps.  A time synchronization
  mechanism is not yet defined.
- **Downlink acknowledgment routing:** when a device responds to a
  downlink command, the response is cached by the delivering gateway
  and forwarded via sync.  If the device was offline for days, the
  CoAP Token from the original request may have expired on the server.
  The response correlation mechanism needs further specification.
