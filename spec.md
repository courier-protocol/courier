# The Courier Protocol

**Document:** courier-protocol-spec

**Protocol version:** 1

**Status:** Draft. Not an IETF document. No RFC number.

**Author:** F. Schütte

**Date:** December 2026

**First draft:** 2025-11-22

**Licence:** Apache-2.0

## Abstract

Courier carries messages of the Constrained Application Protocol (CoAP)
between a Bluetooth Low Energy (BLE) device and an Internet server. The
messages go through gateways that neither side trusts. Object Security
for Constrained RESTful Environments (OSCORE) protects every message end
to end. Ephemeral Diffie-Hellman Over COSE (EDHOC) establishes the
OSCORE keys with an ephemeral Diffie-Hellman exchange. A gateway
forwards opaque bytes. It forwards them at once if it is online, or
stores them and forwards them later.

Any party can run a gateway and any party can run a server. A device
names its server in its advertisement. No central registry or vendor
cloud exists.

This document specifies version 1 of the protocol. It defines the
identifiers, the BLE transport and the end-to-end messages. It also
defines the interface between gateway and server, the blob transfer and
the security mechanisms.

## Status of This Document

This document is not a document of the Internet Engineering Task Force
(IETF). It is not an Internet-Draft and not an RFC. It has no RFC
number. No standards body reviewed or approved it. It uses the layout of
an RFC only because that layout is familiar to implementers.

This document is a draft. Each part of it can change. The registered
values that are not assigned are marked TBD (Section 10).

Appendix D lists the points that this version does not define. Two
independent implementations cannot be sure to work together before these
points are closed.

This document had no external cryptographic review. Sections 5.4, 8.3
and 8.4 define security mechanisms that are new (Section 2.3). Do not
use the protocol to protect real data before such a review.

This document is the only normative description of the Courier protocol.
Where an implementation or another document differs from this document,
this document is correct. This rule includes the source code and the
other documents in the repository of this document. [RATIONALE] is
informative.

The security considerations are in Section 8.8. The privacy
considerations are in Section 8.9. They are subsections of Section 8 so
that the section numbers of earlier versions stay valid.

All byte counts in this document are computed from the encodings
(Appendix B). This document contains no measured value. The timers,
limits and window sizes follow from assumed storage times (Section 9).

The licence of this document is the Apache License, Version 2.0.

## Table of Contents

- [1. Introduction](#1-introduction)
    - [1.1. Problem](#11-problem)
    - [1.2. Goals and Scope](#12-goals-and-scope)
    - [1.3. Requirements Language](#13-requirements-language)
    - [1.4. Terminology](#14-terminology)
    - [1.5. Notation](#15-notation)
- [2. Architecture](#2-architecture)
    - [2.1. Overview](#21-overview)
    - [2.2. Trust Model](#22-trust-model)
    - [2.3. Reused and New Parts](#23-reused-and-new-parts)
    - [2.4. Versioning](#24-versioning)
- [3. Identifiers](#3-identifiers)
    - [3.1. Server Name and Hint](#31-server-name-and-hint)
    - [3.2. Binding](#32-binding)
    - [3.3. EID](#33-eid)
    - [3.4. Tag](#34-tag)
    - [3.5. Message Identifier](#35-message-identifier)
- [4. BLE Transport](#4-ble-transport)
    - [4.1. Advertisement](#41-advertisement)
    - [4.2. GATT Service](#42-gatt-service)
    - [4.3. Frames](#43-frames)
    - [4.4. Session](#44-session)
    - [4.5. Device and Uplink States](#45-device-and-uplink-states)
    - [4.6. Connection Limits](#46-connection-limits)
- [5. End-to-End Messages](#5-end-to-end-messages)
    - [5.1. Format](#51-format)
    - [5.2. Uplinks](#52-uplinks)
    - [5.3. Downlinks](#53-downlinks)
    - [5.4. Duplicates](#54-duplicates)
    - [5.5. Freshness of Requests](#55-freshness-of-requests)
    - [5.6. Control Resource](#56-control-resource)
- [6. Gateway and Server Interface](#6-gateway-and-server-interface)
    - [6.1. Discovery and Consent](#61-discovery-and-consent)
    - [6.2. Sync](#62-sync)
    - [6.3. Sync Request](#63-sync-request)
    - [6.4. Sync Response](#64-sync-response)
    - [6.5. Forwarding Rules](#65-forwarding-rules)
    - [6.6. Server Rules for Downlinks](#66-server-rules-for-downlinks)
    - [6.7. Gateway Caches](#67-gateway-caches)
    - [6.8. Wait](#68-wait)
- [7. Blob Transfer](#7-blob-transfer)
    - [7.1. Format](#71-format)
    - [7.2. Server Resources](#72-server-resources)
    - [7.3. Frames](#73-frames)
    - [7.4. Device Rules](#74-device-rules)
    - [7.5. Gateway Rules](#75-gateway-rules)
- [8. Security](#8-security)
    - [8.1. Credentials and Provisioning](#81-credentials-and-provisioning)
    - [8.2. Handshake](#82-handshake)
    - [8.3. Handshake over Store-and-Forward](#83-handshake-over-store-and-forward)
    - [8.4. Security Contexts](#84-security-contexts)
    - [8.5. Key Update and Recovery](#85-key-update-and-recovery)
    - [8.6. Change of Server](#86-change-of-server)
    - [8.7. Local Claim](#87-local-claim)
    - [8.8. Security Considerations](#88-security-considerations)
    - [8.9. Privacy Considerations](#89-privacy-considerations)
- [9. Parameters](#9-parameters)
- [10. IANA and Bluetooth SIG Considerations](#10-iana-and-bluetooth-sig-considerations)
- [11. References](#11-references)
    - [11.1. Normative References](#111-normative-references)
    - [11.2. Informative References](#112-informative-references)
- [Appendix A. Firmware Update Profile](#appendix-a-firmware-update-profile)
- [Appendix B. Byte Budgets and Test Vectors](#appendix-b-byte-budgets-and-test-vectors)
- [Appendix C. Ranging Profile](#appendix-c-ranging-profile)
    - [C.1. Evidence of the Position](#c1-evidence-of-the-position)
    - [C.2. New Map Keys](#c2-new-map-keys)
    - [C.3. RSSI](#c3-rssi)
    - [C.4. Order and Consent of the Device](#c4-order-and-consent-of-the-device)
    - [C.5. Encryption of the Link](#c5-encryption-of-the-link)
    - [C.6. Procedure](#c6-procedure)
    - [C.7. Trust and Privacy](#c7-trust-and-privacy)
    - [C.8. Position for Other Systems](#c8-position-for-other-systems)
    - [C.9. Values and Sizes](#c9-values-and-sizes)
    - [C.10. State of This Profile](#c10-state-of-this-profile)
- [Appendix D. Open Issues](#appendix-d-open-issues)
- [Appendix E. Change Log](#appendix-e-change-log)

## 1. Introduction

### 1.1. Problem

BLE devices cannot reach Internet services directly. Existing solutions
bind the device to the gateways and to the cloud of one vendor. In these
solutions the gateway can read or change the traffic.

Courier removes both limits. A device sends CoAP messages [RFC7252] to a
server of its selection through any gateway that is near. The gateway
needs no trust, because OSCORE [RFC8613] protects each message between
device and server.

### 1.2. Goals and Scope

Courier has these goals:

- Many independent servers exist. A device selects its server. The owner
  can move the device to another server.
- Gateways are permissionless. A gateway needs no account, no key and no
  registration. A malicious gateway can drop or delay traffic and can
  observe metadata. It cannot read, change or forge messages.
- Several gateways can carry the same message. The receiver processes
  the first copy that arrives. A later copy gets the stored response and
  causes no second processing.
- The specification reuses published standards (CoAP, OSCORE, EDHOC,
  CBOR, HTTP, TLS). Section 2.3 lists the parts that are new.

This document specifies the following parts:

- The identifiers that a device shows to gateways (Section 3).
- The transport between device and gateway on BLE (Section 4).
- The messages between device and server (Section 5).
- The interface between gateway and server on HTTPS (Section 6).
- The transfer of large immutable data to devices (Section 7).
- The handshake, the security contexts and their management (Section 8).

The following subjects are outside the scope of this document:

- The content of application messages.
- The relay of messages between gateways (Section 6.5).
- An incentive for the operator of a gateway.
- The encoding of the label that the owner receives with the device
  (Section 8.1).
- The algorithm that computes a distance or a position (Appendix C).

Appendix A and Appendix C define two profiles that an implementation can
omit.

### 1.3. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC2119] [RFC8174] when, and only when, they appear in all capitals, as
shown here.

Some rules of this document use the present tense without a key word.
This version does not state a requirement level for these rules
(Appendix D, D-16).

### 1.4. Terminology

| Term | Definition |
|------|-----------|
| Device | A BLE peripheral that implements the Courier GATT service and exchanges OSCORE-protected CoAP messages with one or more servers. |
| Server | An Internet host that terminates EDHOC and OSCORE for its devices and offers the gateway interface of Section 6. |
| Gateway | A BLE central with intermittent or permanent Internet access that forwards messages between devices and servers. It holds no key material of devices or servers. |
| Endpoint | A device or a server. |
| Online, offline | A gateway is online while it has Internet access. Otherwise it is offline. |
| Owner | The person or organization that holds a device and its claim code (Section 8.1). |
| Operator | The party that runs a gateway or a server. |
| Personal device | A phone or a similar device that one person uses and carries. |
| Tool | The software of the owner that runs the local claim (Section 8.7). |
| Binding | The relation between a device and one server: the server name, the pinned server credential and the security contexts. |
| Entry | One pair of server name and EID in the advertisement and in `info`. A binding has one entry, or two during a recovery (Section 8.5). |
| Entry index | The position of an entry in `info`. It selects the binding of a message in a session (Section 4.3). |
| Message | One CoAP message in the format of Section 5.1. |
| Uplink | A message from device to server. |
| Downlink | A message from server to device. |
| Hint | A 4-byte hash of the server name, sent in the advertisement. |
| EID | Ephemeral identifier. A rotating value in the advertisement that only the server of the binding can map to the device. |
| Tag | A hash of an EID. A gateway uses tags to recognize the target of a stored downlink. The tag of an AEAD algorithm has the name "authentication tag" in this document. |
| Context set | The keys that one handshake produced for a binding (Section 8.4). |
| Index | The counter value that selects the OSCORE context of one request (Section 8.4). It is not the entry index. |
| Base context | The OSCORE context of a handshake that protects only the combined request and its response (Section 8.4). |
| Home record | The record of a binding with a version, the server name and the accepted server credentials (Section 5.6). |
| Control request | A POST request to the control resource `/.well-known/courier` inside OSCORE (Section 5.6). |
| Combined request | The request of [RFC9668] that carries EDHOC `message_3` and an OSCORE-protected control request (Section 8.2). |
| Unit | A part of a blob that a device requests: the blob map or one block (Section 7.1). |
| Sighting | The record of a gateway that it received an advertisement with a given EID. |
| Session | One BLE connection between a gateway and a device, from connection to disconnection. A handshake session is the state of one EDHOC run (Section 8.3). |
| Sync | An HTTPS request from a gateway to a server that carries sightings and uplinks and returns downlinks. |
| Handshake | One EDHOC run between device and server. |

### 1.5. Notation

This document defines data structures in CDDL [RFC8610]. Their encoding
is CBOR [RFC8949] with deterministic encoding ([RFC8949] Section 4.2.1).
This document gives a byte layout where a format is not CBOR. Multi-byte
integers in byte layouts are big-endian. `uint32(x)` is a 4-byte
big-endian integer. `||` is concatenation. `X[0..n]` is the first n+1
bytes of X.

SHA-256 is the hash function of [RFC6234]. HMAC-SHA-256 is HMAC
[RFC2104] with SHA-256. HKDF is the function of [RFC5869].

Bit 7 of an octet is the most significant bit. Bit 0 is the least
significant bit. The figures show bit 7 on the left.

A figure with a sequence of messages shows time from top to bottom. The
figures are informative. Where a figure and the text differ, the text is
correct.

This section has open issues (Appendix D, D-30).


## 2. Architecture

### 2.1. Overview

```
              BLE, GATT                 HTTPS, sync
+--------+   (Section 4)   +---------+  (Section 6)   +--------+
| Device | <-------------> | Gateway | <------------> | Server |
+--------+                 +---------+                +--------+
    |                    forwards or stores               |
    |                    opaque bytes                     |
    |                                                     |
    |<-------- EDHOC, then OSCORE (end to end) ---------->|
    |              (Sections 5 and 8)                     |

                 Figure 1: Parties and Hops
```

A device queues uplinks and advertises. A gateway that hears the
advertisement connects to the device. The gateway receives the uplinks
and writes the downlinks that it holds for this device. An online
gateway forwards uplinks to the server in the same session and returns
the responses. An offline gateway stores uplinks and forwards them at
its next sync (Section 6.5).

Every message is a CoAP request or the response to one. Every request
gets exactly one response. A request is complete only when the requester
verifies the OSCORE response. Until then the requester offers the same
bytes again (Sections 5.2 and 5.3). The only exception is `message_1` of
an unprotected handshake, which is complete when the device verifies
`message_2` (Section 4.5).

### 2.2. Trust Model

The device and the server of a binding trust each other after the
handshake authenticates both (Section 8.2). They trust no other party.

A gateway, a BLE node near the device and a network observer are
attackers in this model. A server is an attacker towards devices and
gateways that do not belong to it. A gateway MUST NOT hold key material
of a device or a server. A server MUST NOT use information from a
gateway (sightings, locations, ages) for a security decision.

The security properties are:

- Confidentiality and integrity of message payloads against gateways
  (OSCORE).
- Mutual authentication of device and server and forward secrecy of the
  session keys (EDHOC).
- Protection against replay, and a defined result for a duplicate
  (Section 5.4).
- Freshness of a request where the application requires it
  (Section 5.5).
- A party that does not share a context with a device cannot link the
  device across rotation periods. Section 8.9 lists the limits of this
  property.

Availability is not a security property of this protocol. Section 8.8
lists the attacks that stay possible.

### 2.3. Reused and New Parts

Courier takes these parts from published standards:

| Function | Standard |
|----------|----------|
| Message semantics | CoAP [RFC7252] |
| Message byte format | CoAP over WebSockets message format [RFC8323] Section 4.2 |
| End-to-end protection | OSCORE [RFC8613] |
| Key exchange | EDHOC [RFC9528], method 3, cipher suite 2 |
| Key exchange combined with the first request | [RFC9668] |
| Freshness of requests | Echo option [RFC9175] |
| Large protected messages | Block-wise transfer inside OSCORE [RFC7959] |
| Gateway to server transport | HTTP [RFC9110] over TLS 1.3 [RFC9846] |
| Server authentication towards gateways | Web PKI certificates, checked per [RFC9525] |

Courier deviates from these standards in one point. A server keeps an
EDHOC session when a `message_3` fails verification. [RFC9528]
Section 5.4.3 requires the server to abort the session. Section 8.3
gives the reason and the limit that replaces the abort.

These parts are new in this document. The author found no published
standard that provides them under the trust model of Section 2.2:

1. The advertisement payload with hint and EID (Section 4.1) and the EID
   window of the server (Section 3.3).
2. The frame format and the session rules on GATT (Sections 4.3, 4.4).
3. The consent check and the sync interface (Section 6).
4. The addressing of downlinks that gateways store, by tag and by
   message identifier (Sections 6.4, 6.6).
5. The response cache for duplicates (Section 5.4). OSCORE defines only
   that a receiver does not process a replay.
6. The derivation of one OSCORE context per request and the execution of
   downlink requests in index order (Sections 5.5, 8.4). They change the
   context management only. They do not change the OSCORE message format
   and processing.
7. The rules for a handshake over store-and-forward (Section 8.3).
8. The control resource, the home record and the local claim
   (Sections 5.6, 8.6, 8.7).
9. Blob transfer (Section 7).

Parts 5, 6 and 7 are security mechanisms. They need a cryptographic
review before this specification is frozen.

No mandatory behaviour depends on an unpublished document. The firmware
update profile (Appendix A) depends on SUIT documents that are not
published as RFCs. An implementation can omit that profile. An
implementation can also omit the ranging profile (Appendix C). The
ranging profile needs Bluetooth 6.0 for the measurement of a distance.

### 2.4. Versioning

This document defines protocol version 1. The version appears in the
advertisement (Section 4.1), in `info` (Section 4.2), in `consent` and
in every sync request (Section 6). A receiver MUST ignore an
advertisement or an `info` with a version it does not support. A gateway
MUST use a version that the `consent` of the server lists.

The CDDL in this document describes what a sender of version 1 sends. A
receiver MUST ignore a map key that it does not know. Extensions of
version 1 use map keys of 16 and above, which the CDDL shows as
`ext-key`:

```cddl
ext-key = uint .ge 16
```

This section has open issues (Appendix D, D-21).


## 3. Identifiers

### 3.1. Server Name and Hint

The `server-name` identifies a server. The `server-name` is a DNS host
name in lowercase A-label form [RFC5890] without a trailing dot and
without a port. Its length is 4 to 100 bytes. A `server-name` MUST NOT
be an IP address literal.

```
hint = SHA-256("courier hint" || 0x00 || server-name)[0..3]
```

The hint identifies the server in the advertisement. It is not unique.
With 100,000 servers, the expected number of pairs of names that share a
hint is about 1.2. A gateway MUST NOT derive the destination of an
uplink from the hint alone. The destination is the `server-name` that
the device sends in `info` (Section 4.2).

No registry maps hints to names. A gateway learns the name from the
device and resolves it with DNS (Section 6.1).

This section has open issues (Appendix D, D-10).

### 3.2. Binding

A device has 1 to 4 bindings. A device MUST support 2 bindings, because
a change of server needs a second binding for a limited time
(Section 8.6). Each binding has its own server name, pinned server
credentials, security contexts and EID key. A device with one server
uses one binding. On the BLE hop a binding appears as an entry of `info`
(Section 4.2). The entry index selects the binding of a message
(Section 4.3).

A server identifies a device by the credential identifier `kid_I`
(Section 8.1). No device identifier appears outside EDHOC and OSCORE
protection.

### 3.3. EID

The device keeps one 32-bit counter `n` for all bindings. The device
increments `n` every 900 s of operation. The tolerance of this period is
2 %. The device stores a reserved value of `n` in non-volatile memory at
least every 16 increments. After a reboot the device continues at the
stored reserved value, which is higher than every value used before.

For a binding with an active security context (Section 8.4), with the
`K_eid` of the context set that the device uses:

```
EID(n) = HMAC-SHA-256(K_eid, uint32(n))[0..7]
```

For an unprotected handshake session (Section 8.3):

```
EID_hs = SHA-256("courier hs" || message_1)[0..7]
```

`EID_hs` is constant while that handshake session exists. Only a party
that holds `message_1` can compute it.

A binding in recovery (Section 8.5) has an active context and an
unprotected handshake session. It uses `EID(n)` and `EID_hs` in two
separate entries of the advertisement and of `info` (Sections 4.1, 4.2).

When `n` changes, the device MUST change its BLE device address and
every `EID(n)` at the same moment. `EID_hs` does not change with `n`.
The device MUST use a resolvable or non-resolvable private address. The
device MUST NOT distribute an Identity Resolving Key and MUST NOT
require pairing or bonding.

**EID window of the server.** The server has no trusted source for the
current value of `n`. It collects evidence. A piece of evidence is a
pair (`n_e`, `t_e`). `n_e` is a counter value. `t_e` is the time, by the
clock of the server, at which the server received `n_e`. Two sources
exist:

- The `n` of a `ctl-up` in a request that the server verified
  (Section 5.6).
- An EID that a gateway reported and that the server resolved to a
  counter value inside the window. A party without `K_eid` cannot
  compute an EID that the device did not advertise. A resolved EID
  therefore shows that the device reached this counter value. It does
  not show when.

The server keeps two values per binding:

```
n_low  = the highest n_e of all evidence
n_high = the maximum over all evidence of
         n_e + ceil(1.02 x (now - t_e) / 900 s) + 32
```

The server MUST resolve an EID that matches a counter value from n_low -
96 to n_high. Evidence can only raise the two values. A gateway that
reports an old EID or a false `age` therefore cannot move the window
away from the device. The `age` of Section 6.3 is not an input.

The lower margin of 96 values covers 24 h. With it the server resolves
an EID that a gateway heard up to 24 h before the newest evidence
(Section 6.6). The upper margin of 32 values covers two reboots of the
device. The window grows by one value per rotation period without
evidence. The server MAY limit the window to 4096 values. It then raises
the lower edge.

The following rules keep the window small:

- After every reboot the device MUST queue a control request
  (Section 5.6) on each binding with an active context.
- The device SHOULD queue a control request on a binding when it
  verified no response on this binding for 24 h. A device MAY use a
  longer interval of up to 7 days.
- The device SHOULD queue a control request on a binding when an
  application uplink waits for an index (Section 8.4) and no control
  request is in the queue. The verified response raises U, so the
  uplink gets an index. Without this rule a device that deleted 56
  uplinks before their responses arrived stays silent for up to 7 days.
- A verified uplink can arrive with a reported EID that the window does
  not resolve. The server SHOULD then search the counter values up to
  n_low + 4096 once. A match is evidence.

The server resolves EIDs under every context set that it holds for the
binding (Section 8.5). A window that does not contain the counter of the
device makes sightings of this device unresolvable until the next
evidence. It has no effect on uplinks, because the server finds the
context of an uplink from the message itself.

This section has open issues (Appendix D, D-13).

### 3.4. Tag

```
tag = SHA-256("courier tag" || eid)[0..7]
```

`eid` is the EID as advertised (6 or 8 bytes, Section 4.1). A server
addresses a downlink with tags. A gateway computes the tag of each EID
it hears and compares. A gateway cannot compute an EID from a tag.

### 3.5. Message Identifier

```
msg-id = SHA-256(msg)[0..7]
```

`msg` is the complete message (Section 5.1). Gateways and servers
compute the identifier from the bytes. No party assigns it. It
identifies the bytes that a gateway holds. The duplicate rule of
Section 5.4 does not use it.


## 4. BLE Transport

### 4.1. Advertisement

A device advertises with legacy advertising PDUs [BT-CORE]. It uses
`ADV_IND` (connectable, undirected) while it accepts connections and
`ADV_NONCONN_IND` while its connection budget does not allow a
connection (Section 4.6). The advertisement uses no scan response data.
The device does not use extended advertising. A BLE 4.2 controller is
sufficient.

The device MUST NOT put a local name into the advertisement. It MUST NOT
put any other identifier into the advertisement that is stable across
EID changes.

**Profile S** uses a 16-bit service UUID that the Bluetooth SIG assigns
(value TBD, Section 10). Gateways and devices MUST support Profile S
when the UUID is assigned.

```
AD structure            Bytes   Content
Flags (0x01)            3       02 01 06
16-bit UUID list (0x03) 4       03 03 <uuid16, little-endian>
Service Data (0x16)     17      10 16 <uuid16> <payload, 13 bytes>
Total                   24 of 31

payload:
octet 0      flags
octet 1-4    hint       (Section 3.1)
octet 5-12   eid        (Section 3.3)

  0       1       2       3       4       5      ...     12
 +-------+-------+-------+-------+-------+-------+---+-------+
 | flags |              hint             |        eid        |
 +-------+-------+-------+-------+-------+-------+---+-------+

          Figure 2: Payload of Profile S, 13 Octets
```

**Profile L** is the interim profile until the 16-bit UUID is assigned.
It uses the 128-bit service UUID `c616955a-b6d2-418a-b730-52c9e8818982`.

```
AD structure             Bytes   Content
Flags (0x01)             3       02 01 06
Service Data (0x21)      28      1b 21 <uuid128, little-endian>
                                 <payload, 10 bytes>
Total                    31 of 31

payload:
octet 0      flags
octet 1-3    hint[0..2]
octet 4-9    eid[0..5]

  0       1       2       3       4      ...      9
 +-------+-------+-------+-------+-------+---+-------+
 | flags |      hint[0..2]       |     eid[0..5]     |
 +-------+-------+-------+-------+-------+---+-------+

          Figure 3: Payload of Profile L, 10 Octets
```

The advertisement of Profile L has no space for a UUID list. While the
app of a gateway is in the background, iOS filters advertisements by
this list. A device with Profile L therefore also sends the **wake
advertisement**:

```
AD structure             Bytes   Content
Flags (0x01)             3       02 01 06
128-bit UUID list (0x07) 18      11 07 <uuid128, little-endian>
Total                    21 of 31
```

The device MUST send the wake advertisement only while all of these
conditions are true:

- An uplink of at least one advertised entry is QUEUED.
- The device is connectable.
- The local claim window is closed.

The wake advertisement alternates with the advertisements of the entries
and has the same address and interval. It has no payload and thus no
identifier of the device. Section 4.6 has the rules for gateways.

The 6-byte EID of Profile L is too short for a product (Section 8.9). A
device in a product MUST NOT use Profile L.

The flags octet:

```
   7   6   5   4   3   2   1   0
 +---+---+---+---+---+---+---+---+
 |  version  |  rsvd | C | B | D |
 +---+---+---+---+---+---+---+---+

       Figure 4: Flags Octet

bits 7-5   version, 001 for this document
bits 4-3   reserved, sent as 0, ignored on receipt
bit 2      CLAIM         the local claim window is open (Section 8.7)
bit 1      BLOB_WANTED   the device wants blob data (Section 7)
bit 0      DATA_READY    an uplink of the advertised entry is QUEUED
                         (Section 4.5)
```

An advertising event carries the hint and EID of one entry. A binding
has one entry. A binding in recovery has two entries, one with `EID(n)`
and one with `EID_hs` (Section 8.5). A device with several entries
alternates between them from one advertising event to the next.
`DATA_READY` describes the advertised entry. `BLOB_WANTED` and `CLAIM`
describe the device.

Advertising intervals:

| Condition | Interval |
|-----------|----------|
| No uplink is QUEUED | 1285 ms |
| An uplink is QUEUED, first 60 s | 152.5 ms |
| An uplink is QUEUED, 60 s to 10 min | 417.5 ms |
| An uplink is QUEUED, after 10 min | 1022.5 ms |

These values are RECOMMENDED. A device MAY use an interval of up to
10.24 s while no uplink is QUEUED. The times count from the moment at
which the device entered the READY state (Section 4.5).

This section has open issues (Appendix D, D-1).

### 4.2. GATT Service

The service UUID is the UUID of the advertised profile. The service has
one characteristic:

| Property | Value |
|----------|-------|
| Name | Courier Transfer |
| UUID | `6618bec3-cc2b-4b70-a36a-a9809677fdec` |
| Properties | Write Without Response, Notify |
| Descriptors | Client Characteristic Configuration (CCCD) |

The device sends frames to the gateway as notifications. The gateway
sends frames to the device with Write Without Response. One attribute
value holds exactly one frame (Section 4.3). The protocol does not use
ATT long writes, indications or L2CAP channels. The device MUST make the
characteristic accessible without encryption, authentication or bonding
on the link.

The gateway SHOULD start an ATT MTU exchange after the connection. The
device SHOULD support an ATT_MTU of 247 or more. The device and the
gateway MUST operate with every ATT_MTU from 23 upwards. Blob transfer
has a higher minimum (Section 7).

The first message that the device sends in a session is `info`:

```cddl
info = {
  0 => 1,                 ; Courier version
  1 => [1*8 entry],       ; index in this array = entry index
  2 => uint .ge 512,      ; largest message in bytes that the device accepts
  ? 3 => true,            ; device supports blob transfer
  ? 4 => true,            ; local claim window is open (Section 8.7)
  * ext-key => any,
}
entry       = [server-name, eid]
server-name = tstr .size (4..100)
eid         = bstr .size 6 / bstr .size 8
```

The device MUST put into `info` the entry whose hint and EID it
advertised before the connection. The device MAY omit other entries that
have no uplink to offer. The entry index is valid for this session only.
The gateway MUST check that one entry matches the advertised hint and
EID. On a mismatch the gateway MUST disconnect and MUST discard what it
received in this session. After a wake advertisement (Section 4.1) the
gateway has no advertised hint and EID. It then omits this check and
takes the hint and the EID from `info`.

The form of the `eid` follows the profile. In a session of Profile L,
the device MUST send `eid[0..5]` (6 bytes) as the `eid` of each entry.
In a session of Profile S, the device MUST send the `eid` with 8 bytes.
In Profile L, the gateway compares the advertised hint with `hint[0..2]`
of each `server-name`. The tag of Section 3.4 then has the same input in
the device, the gateway and the server.

This section has open issues (Appendix D, D-21).

### 4.3. Frames

The first byte of every frame is the header.

```
   7   6   5   4   3   2   1   0
 +---+---+---+---+---+---+---+---+
 | type  |  depend on the type   |
 +---+---+---+---+---+---+---+---+

       Figure 5: Frame Header

bits 7-6   type   0 = MSG, 1 = CTRL, 2 = BLOB, 3 = reserved
bits 5-0   depend on the type
```

A receiver MUST ignore a frame of type 3 and a CTRL frame with an
unknown code.

**MSG** frames carry one message in one or more segments.

```
header:  bits 7-6 = 0 | bit 5 = F (first segment) | bit 4 = 0 |
         bits 3-0 = num

   7   6   5   4   3   2   1   0
 +---+---+---+---+---+---+---+---+
 | 0   0 | F | 0 |      num      |
 +---+---+---+---+---+---+---+---+

first segment:   header(F=1)  entry:uint8  length:uint16  data
other segments:  header(F=0)  data

 +--------+--------+--------+--------+------ ... ------+
 | header | entry  |      length     |      data       |
 +--------+--------+--------+--------+------ ... ------+

 +--------+------ ... ------+
 | header |      data       |
 +--------+------ ... ------+

    Figure 6: MSG Header, First Segment and Other Segments
```

- `num` is the message number. Each direction starts at 0 in a session
  and adds 1 per message, modulo 16.
- `length` is the length of the message in bytes.
- `entry` is the entry index of `info`, or one of two local values. The
  value 254 marks `info` itself. The value 255 marks a message of the
  local claim (Section 8.7). A gateway MUST NOT forward a message with
  the entry value 254 or 255 to a server.
- A frame has at most min(ATT_MTU - 3, 512) bytes. A sender fills every
  segment except the last up to this limit. It sends the segments of one
  message without frames of another message between them. A sender MAY
  send CTRL frames between segments.

A message is complete when the receiver holds `length` bytes. If a first
segment arrives while a message is incomplete, the receiver MUST discard
the incomplete message. The receiver MUST discard a message that is
longer than its limit, and segments beyond `length`. A gateway MUST
discard an uplink that is shorter than 4 bytes or longer than 1152
bytes.

A sender never segments a **CTRL** frame.

```
header:  bits 7-6 = 1 | bits 5-0 = code

   7   6   5   4   3   2   1   0
 +---+---+---+---+---+---+---+---+
 | 0   1 |         code          |
 +---+---+---+---+---+---+---+---+

       Figure 7: CTRL Header
```

| Code | Name | Direction | Following bytes |
|------|------|-----------|-----------------|
| 1 | ACK | both | `num`: uint8, the number of a complete message |
| 2 | END | both | none |
| 3 | WAIT | gateway to device | `seconds`: uint8, 1 to 10 |
| 4 | BLOB-WANT | device to gateway | Section 7.3 |
| 5 | BLOB-STATUS | gateway to device | Section 7.3 |
| 6 | NACK | gateway to device | `num`: uint8, then `reason`: uint8 |

A receiver sends ACK for every complete message that it accepts. An ACK
from a gateway states that the gateway forwards or stores the message.
An ACK from a device states that the device received the message.

A gateway MUST NOT send an ACK for an uplink that it will not forward or
cannot store. It sends NACK in place of the ACK. The reasons are:

| Reason | Meaning |
|--------|---------|
| 1 | The gateway cannot take the uplink now, for example because its cache is full. |
| 2 | The gateway does not serve the server of this entry, for example after a failed consent check (Section 6.1). |

A device treats an unknown reason as reason 1. A NACK is a statement of
an untrusted gateway. It only starts the re-offer timer of Section 4.5.

A sender MUST NOT have more than 8 messages without ACK or NACK.

The frame layer has no retransmission and no window. The link layer
delivers attribute values in order. The length check detects a lost
segment. The sender offers the message again in a later session. An ACK
is not an acknowledgement of delivery to the server. Only a verified
OSCORE response is (Section 5.2).

Section 7.3 defines the **BLOB** frames.

Segments per message, computed for the first segment overhead of 4 bytes
and 1 byte for each other segment:

| ATT_MTU | 63 bytes | 128 bytes | 512 bytes | 1152 bytes |
|---------|----------|-----------|-----------|------------|
| 23 | 4 | 7 | 28 | 61 |
| 185 | 1 | 1 | 3 | 7 |
| 247 | 1 | 1 | 3 | 5 |
| 517 | 1 | 1 | 2 | 3 |

An attribute value is at most 512 bytes [BT-CORE]. With ATT_MTU 517 a
frame therefore holds 512 bytes.

This section has open issues (Appendix D, D-19, D-20 and D-22).

### 4.4. Session

```
Gateway                                          Device
  | connect, MTU exchange                           |
  | enable notifications (CCCD = 0x0001) ---------> |
  | <---------------------------- MSG info (254)    |
  | ACK ------------------------------------------> |
  | <---------------------------- MSG uplink 1..k   |
  | ACK or NACK (per message) --------------------> |
  | <---------------------------- END               |
  | MSG downlink (any time after info) -----------> |
  | <---------------------------- ACK               |
  | <---------------------------- MSG response, END |
  | WAIT(n) (if a server answer is pending) ------> |
  | MSG response from server ---------------------> |
  | <---------------------------- ACK, END          |
  | END ------------------------------------------> |
  |                                 device disconnects

            Figure 8: Example of a Session
```

END states that its sender has no further frame to send at this moment.
An END becomes void when its sender sends or receives a MSG frame, a
BLOB-WANT or a BLOB frame after it. A side whose END became void sends
END again when it has no further frame to send.

Rules for the device:

1. After the gateway enabled notifications, the device sends `info`. It
   then sends every QUEUED uplink of the entries listed in `info`. It
   then sends up to 8 HANDED-OFF uplinks of these entries that it
   offered last more than 60 s before, the oldest first (Section 4.5).
   It then sends END.
2. The device does not wait for a response between two uplinks.
3. The device processes each downlink when it is complete. If the
   downlink is a request, the device sends the response as a message. If
   the downlink causes a new uplink, for example the combined request
   after `message_2` (Section 8.2), the device sends this uplink in the
   same session.
4. The device disconnects when all of the following conditions are true.
   During blob transfer, rule 7 of Section 7.4 applies in place of this
   rule.
    - The device processed every complete downlink.
    - The last END of the device is not void.
    - The device received an END that is not void.
    - Each message of the device has an ACK or a NACK.

Rules for the gateway:

1. The gateway MAY send downlinks as soon as it validated `info`.
2. The gateway forwards complete uplinks as Section 6.5 defines. It does
   not interpret them.
3. The gateway sends END when all of the following conditions are true.
   An offline gateway has no outstanding sync.
    - The gateway received an END of the device that is not void.
    - The gateway has no downlink to write.
    - No sync that contains an uplink of this session is outstanding.
4. While a sync is outstanding, or after the server announced a response
   (status 2, Section 6.4), the gateway MAY send WAIT. It MUST NOT send
   more than two WAIT frames in a session.

A gateway cannot know if a downlink causes a further uplink. The END
rules cover this case. The further uplink makes the END of the gateway
void. The gateway sends END again after it forwarded the uplink and
wrote the result.

Timeouts of the device:

| Limit | Default | Action |
|-------|---------|--------|
| Notifications not enabled after connection | 3 s | Disconnect |
| No complete message, ACK or NACK received | 5 s | Disconnect |
| Extension by one WAIT(n) | n seconds, at most 10 | Applies once to the 5 s limit |
| Extension by BLOB-STATUS with state 1 | 10 s, once per session | Applies once to the 5 s limit (Section 7.4) |
| Session duration | 30 s | Disconnect |
| Session duration during blob transfer | 120 s | Disconnect (Section 7.4) |

Only a complete message, an ACK, a NACK and a verified blob unit restart
the 5 s limit. Single segments and unknown frames do not. The device
does not start the 5 s limit while it processes a downlink. The gateway
SHOULD disconnect 2 s after both sides sent an END that is not void, if
the device did not disconnect. The gateway SHOULD disconnect a session
that lasts longer than the limits of the device.

This section has open issues (Appendix D, D-17, D-18 and D-19).

### 4.5. Device and Uplink States

Each uplink in the device has one of these states:

| State | Meaning |
|-------|---------|
| QUEUED | The uplink waits for a gateway. |
| HANDED-OFF | The device offered the uplink in a session. The re-offer timer runs. |
| DONE | The uplink is complete and deleted. |
| EXPIRED | The lifetime ended before the uplink was complete, or the server cannot read the uplink any more. The device deletes the uplink and informs the application. |

| From | Event | To |
|------|-------|----|
| (new) | Application or protocol creates an uplink | QUEUED |
| QUEUED | ACK from a gateway | HANDED-OFF |
| QUEUED | NACK from a gateway, or the session ends and the offered uplink has neither ACK nor NACK | HANDED-OFF |
| HANDED-OFF | Re-offer timer expires | QUEUED |
| QUEUED, HANDED-OFF | The device verifies the OSCORE response | DONE |
| QUEUED, HANDED-OFF | Only for `message_1` of an unprotected handshake: the device verifies `message_2` and stores the combined request (Section 8.3) | DONE |
| QUEUED, HANDED-OFF | Lifetime ends, or the index leaves the window (Section 8.4) | EXPIRED |
| QUEUED, HANDED-OFF | The server lost the context set of the uplink, under the conditions of Section 8.5 | EXPIRED |

An uplink leaves QUEUED after every session in which the device offered
it. A gateway that takes no uplinks therefore cannot keep the device in
the READY state.

The re-offer timer after the k-th entry of an uplink into HANDED-OFF is
min(60 s x 4^(k-1), 1 h). The device multiplies this value by a random
factor from 0.75 to 1.25. The values before the multiplication are 1, 4
and 16 minutes, then 1 hour. The default lifetime of an uplink is 72 h.
The application MAY set a shorter lifetime.

An ACK from a gateway does not show that the uplink travels to the
server. The device therefore also offers HANDED-OFF uplinks in sessions
that exist for another reason (rule 1 of Section 4.4). Such an offer
does not change k and does not restart the timer.

The device MUST send identical bytes each time it offers an uplink. If
the application needs the queued uplinks after a reboot, the device MUST
store them and their state in non-volatile memory. If the queue is full,
the implementation selects the uplink to drop. The device MUST NOT drop
a handshake message or a control message to make room for an application
uplink.

The state of the device follows from the uplink states:

| Device state | Condition | Advertisement |
|--------------|-----------|---------------|
| IDLE | No uplink exists | `DATA_READY` = 0 in all entries |
| WAITING | Uplinks exist, all are HANDED-OFF | `DATA_READY` = 0 in all entries |
| READY | At least one uplink is QUEUED | `DATA_READY` = 1 in the entries with a QUEUED uplink |
| CONNECTED | A session is active | Stopped |

| From | Event | To |
|------|-------|----|
| IDLE, WAITING, READY | A gateway connects | CONNECTED |
| CONNECTED | Session ends for any reason, including a timeout | IDLE, WAITING or READY, by the condition above |
| IDLE, WAITING | An uplink becomes QUEUED | READY |
| READY | The last QUEUED uplink becomes DONE or EXPIRED and others are HANDED-OFF | WAITING |
| READY, WAITING | The last uplink becomes DONE or EXPIRED | IDLE |
| any | Reboot | IDLE, WAITING or READY, by the stored uplinks |

A device accepts connections in IDLE, WAITING and READY, within the
limits of Section 4.6. A device that supports a second simultaneous
connection MAY continue to advertise in CONNECTED.

This section has open issues (Appendix D, D-26).

### 4.6. Connection Limits

A device cannot identify gateways. It therefore limits connections in
total.

The device keeps a connection budget of 12 tokens. It adds one token
every 5 minutes, up to 12. Each accepted connection takes one token. A
session in which the device verified at least one OSCORE message, one
EDHOC `message_2` or one blob unit returns its token.

| Device state | The device is connectable while the budget is |
|--------------|-----------------------------------------------|
| READY | above 0 |
| IDLE, WAITING | above 6 |

Otherwise the device MUST advertise with `ADV_NONCONN_IND` and the same
payload. Gateways then still record sightings. The 6 tokens that IDLE
and WAITING do not use are a reserve for sessions that carry a queued
uplink. Connections that only read `info` cannot use them up.

After the end of a session with a device, the gateway MUST NOT connect
to a device with the same EID for 60 s. This time is the hold-down. The
hold-down does not apply if the gateway received a new downlink for this
device after that session. The hold-down takes precedence over
`DATA_READY`.

A gateway connects to a device when no hold-down applies and at least
one of these conditions is true:

- `DATA_READY` is 1 and the gateway can take an uplink for this entry.
  The gateway cannot take an uplink in two cases. In the first case,
  every name that it cached for the hint has a failed consent check
  (Section 6.1). In the second case, the gateway holds the largest
  permitted number of uplinks for this EID (Section 6.7).
- The gateway holds a downlink with the `wake` flag whose tag matches
  the EID (Section 6.4).
- `BLOB_WANTED` is 1 and the gateway offers blob transfer.
- The gateway supports Appendix C and holds a ranging request whose tag
  matches the EID.
- The hint is unknown to the gateway. This connection serves to read the
  server name. A hint is known as soon as the gateway received a valid
  `info` with an entry for it. The gateway MUST NOT make such
  connections for more than 10 unknown hints per hour. It MUST NOT make
  more than 3 such connections per hour for the same hint.

A gateway that receives a downlink with the `wake` flag checks these
conditions at once for the advertisements of the last 60 s. If a tag of
the downlink matches the EID of such an advertisement and the
advertisement was connectable, the gateway SHOULD connect to its address
without a further advertisement. If this connection fails, the gateway
connects when it receives the next advertisement of the device.

A gateway MUST NOT connect while the `CLAIM` flag is 1, unless it is a
tool for the local claim (Section 8.7).

Some gateways do not receive the payload of an advertisement, for
example a phone in the background. Such a gateway MAY connect after a
wake advertisement (Section 4.1). It cannot apply the conditions above.
These rules apply instead:

- The hold-down applies to the address of the device.
- The gateway counts the sessions of the last hour in which it accepted
  no uplink. While this number is 6 or more, the gateway MUST NOT
  connect after a wake advertisement.

A gateway that receives the payload MUST ignore the wake advertisement.

A gateway that holds a downlink without the `wake` flag delivers it when
it connects for another reason.

This section has open issues (Appendix D, D-7 and D-25).


## 5. End-to-End Messages

### 5.1. Format

A message is a CoAP message in the format of [RFC8323] Section 4.2:

```
 0 1 2 3 4 5 6 7
+-------+-------+----------+-------------+---------+------+---------+
| Len=0 |  TKL  | Code (1) | Token (TKL) | Options | 0xFF | Payload |
+-------+-------+----------+-------------+---------+------+---------+

                    Figure 9: Message Format
```

Len and TKL have 4 bits each. The Code has 1 byte. The Token has TKL
bytes.

The format has no message type and no Message ID. No hop uses the CoAP
message layer of [RFC7252] (confirmable messages, retransmission,
deduplication by Message ID). The frame layer of Section 4.3 and the
sync body of Section 6.3 give the message length.

The size of a message is at most 1152 bytes. A device MUST accept
messages of at least 512 bytes. It states its limit to gateways in
`info` and to the server in `ctl-up` (Section 5.6). A server MUST NOT
send a message that is longer than the limit that it verified in a
`ctl-up`. Without such a value the limit is 512 bytes. Gateways and
servers MUST accept 1152 bytes. A larger representation uses block-wise
transfer [RFC7959] inside OSCORE ([RFC8613] Section 4.1.3.4) or blob
transfer (Section 7). An endpoint MUST NOT use outer Block options.

The same bytes travel on both hops. A gateway MUST treat a message as an
opaque byte string. It MUST NOT parse, change or create a message.

A device MUST protect every message with OSCORE [RFC8613], with these
exceptions:

- EDHOC `message_1` of an unprotected handshake, and the EDHOC part of
  the combined request (Section 8.2).
- Messages of the local claim before its context exists (Section 8.7).

A device MUST ignore every message from a gateway that OSCORE does not
protect, with two exceptions:

- An EDHOC `message_2` that matches a pending handshake by its token.
  The device verifies it with EDHOC (Section 8.3). A verified
  `message_2` completes the `message_1` uplink.
- A 4.01 response that matches a HANDED-OFF or QUEUED uplink by its
  token. It is only a hint for recovery, except for an uplink under a
  context set that a recovery replaced (Section 8.5).

No other unprotected message changes the state of an uplink, a context
or a binding. This includes EDHOC error messages.

Tokens: a device uses a token of at least 2 random bytes for each
request. A server uses a token of 8 random bytes. An endpoint MUST NOT
use a token again while a request with this token is not complete. A
response carries no `kid`. The requester finds the request of a response
by the token and then verifies the response with the context of that
request. It discards a response that matches no pending request.

OSCORE does not protect the token ([RFC8613] Section 4.2). A gateway can
change it. A response to a copy with a changed token then matches no
pending request, and the requester discards it. The effect equals a
dropped message. With the rule of Section 5.4, such a copy does not
block the genuine one.

An endpoint MUST NOT use the Observe option [RFC7641] in version 1,
because each request has exactly one response (Section 8.4).

This section has open issues (Appendix D, D-5).

### 5.2. Uplinks

An uplink that is a request is complete when the device verifies the
OSCORE response to it. This is the only acknowledgement. The device MUST
NOT complete an uplink because of a response without valid OSCORE
protection. The only exception is `message_1` of an unprotected
handshake, which a verified `message_2` completes (Section 8.3).

The response reaches the device on one of two paths. The device MUST
support both and MUST NOT assume one of them.

- In the session in which a gateway received the uplink, if the gateway
  is online and the server answers in time.
- As a downlink in a later session, possibly through another gateway
  (Sections 6.4 and 6.6).

The server processes a request once. It stores the response and returns
the stored response for every later copy of the request (Section 5.4).

### 5.3. Downlinks

A downlink is a request from the server to the device, or a response to
an uplink. The device answers every valid downlink request with one
OSCORE response. The response travels as an uplink in the same session.
If the gateway does not send ACK for the response, the device does not
keep the response in the uplink queue. The response cache of Section 5.4
provides it when the request arrives again.

A downlink request is complete when the server verifies the OSCORE
response. The server MUST continue to distribute the request until then,
or until the server abandons it (Section 6.6). A statement of a gateway
about delivery does not exist in this protocol.

Section 8.4 limits the downlink requests of a binding that are neither
complete nor abandoned to 4. The device executes downlink requests in
the order of their indexes (Section 5.5).

This section has open issues (Appendix D, D-14 and D-27).

### 5.4. Duplicates

Several gateways can deliver the same message, and a requester offers a
request again until it is complete. OSCORE alone discards such a copy as
a replay ([RFC8613] Section 7.4), and the requester would never receive
the response. Courier therefore adds a response cache in front of the
OSCORE processing of a request. This rule is new.

The cache compares only the parts of a request that OSCORE protects:

```
req-hash = SHA-256(uint8(L) || option || payload)
```

`option` is the value of the OSCORE option and L is its length in bytes.
`payload` is the complete CoAP payload. For the combined request it
contains `message_3` and the OSCORE ciphertext. The hash does not cover
the token, the outer code and the other outer options. A gateway can
change them without an effect on the OSCORE verification.

A receiver (server for uplinks, device for downlinks) MUST handle a
protected request in this order:

1. It finds the context from the `kid` (Section 8.4).
2. If the receiver processed the request of this context before, it
   compares the `req-hash` of the received message with the stored
   value. If the values are equal and a response is stored, the receiver
   returns the stored response with the token of the received copy. It
   does nothing else. Otherwise it discards the message without a
   response.
3. Otherwise the receiver verifies the request with OSCORE. If the
   verification fails, it discards the message. The context stays
   unused. If the verification succeeds, the receiver processes the
   request and protects the response. It records the request as
   processed and stores the `req-hash` and the response without its
   token in one atomic write to non-volatile memory. It MUST NOT send
   the response before this write succeeded. It sends the response with
   the token of the received copy.

The receiver MAY process the request before the write only if every
effect of the processing is part of the same write, or if the receiver
discards the effect when the write fails. Otherwise it MUST record the
request as processed in non-volatile memory before it processes the
request, and it stores the response in a second write. This applies to a
device that executes a request with an effect outside of its memory, and
to a server application that does not declare that all its effects are
part of the write. If the receiver stops between the two writes, the
response is lost, and the receiver discards later copies of the request.

An application can create its response later. The receiver then records
the request without a response, and the application starts its work only
after this write succeeded. The response follows in a second write.

If the write that records the request fails, the receiver MUST discard
the protected response and MUST NOT send it. The request is then not
processed. The next copy gets a new response under the same key and
nonce, so the first response must never leave the receiver. The one
exception is a response that the receiver reads from the stored state,
because the write took effect. A server returns status 1 for an uplink
whose write failed (Section 6.4). If the receiver does not know whether the
write took effect, it MUST read the stored state before it processes a
message of this context again, or make each later write for this context
fail if the stored state differs from the state that it expects.

The receiver MUST execute the test in step 2 and the record in step 3 as
one atomic operation per context ([RFC8613] Section 7.4). A server with
several instances MUST apply it across all instances. At most one
instance succeeds with the write for a request, and only this instance
sends a response. Two different responses under one context that leave
the receiver would use the same key and nonce.

Retention:

- The server MUST keep the stored response for at least 96 h after it
  processed the request. The 96 h are the uplink lifetime of 72 h plus
  the gateway storage of 24 h.
- The device MUST keep the stored responses for the 4 highest downlink
  indexes that it processed (Section 8.4). It MUST delete each of them
  96 h after it processed the request and keep only the record. It then
  discards copies of this request. The limit bounds the time in which a
  recorded request identifies the device (Section 8.9).
- The device SHOULD keep the responses in non-volatile memory. If the
  device loses a response in a reboot, it discards later copies of that
  request. The server abandons the request after its own timeout.

The server keeps the same cache for the EDHOC messages of a handshake
(Section 8.3).

This section has open issues (Appendix D, D-2 and D-12).

### 5.5. Freshness of Requests

OSCORE shows that a downlink request is authentic and was not processed
before. It does not show when the server sent it. A gateway can hold a
request back and deliver it later. Only the gateway enforces the TTL of
Section 6.4.

A device MUST apply the Echo option [RFC9175] to every resource for
which a delayed request is harmful:

1. The device answers a request without a valid Echo value with a
   protected 4.01 response that carries a new Echo value.
2. The server sends the request again as a new request with this Echo
   value.
3. The device accepts the request if it issued the Echo value at most
   `ECHO_LIFETIME` ago by its own clock and after its last reboot.

The requirement depends on the request:

| Request | Requirement |
|---------|-------------|
| Read without side effect | None. |
| Change of a state that a later request can correct (for example a reporting interval) | The device SHOULD use Echo. Default `ECHO_LIFETIME` 24 h. |
| Action with physical, safety or access effect (for example unlock) | The device MUST use Echo. Default `ECHO_LIFETIME` 30 s. The action therefore needs an online gateway. |

**Order.** Gateways can deliver downlink requests in any order. The
device executes them in the order of their indexes. Section 8.4 states
the requirements with the limits of the window:

- The device executes a request only if its index is higher than every
  index that the device processed.
- The device answers a request with a lower index that it did not
  process and that is inside the window with a protected 4.09 response.
  It does not execute the request. It records the index as processed and
  stores the response under Section 5.4.

A request that the server replaced by a later one therefore cannot take
effect after the later one. A request that a gateway holds back becomes
invalid when the device processed any request with a higher index. The
server learns the result of each index from a verified response. It
sends the content of a request that got 4.09 again under a new index if
the application still wants the content.

Uplinks carry no trusted time. The `age` of Section 6.3 comes from the
gateway. A device with a clock puts the time of a reading into the
protected payload.

This section has open issues (Appendix D, D-4).

### 5.6. Control Resource

Device and server each offer the resource `/.well-known/courier` inside
OSCORE. The method is POST, the Content-Format is 60 (application/cbor)
and the success response is 2.04. The device sends `ctl-up` as a request
payload to the server and as a response payload to a control request of
the server. The server sends `ctl-down` the other way.

```cddl
ctl-up = {
  1 => uint,              ; n, the EID counter when the message was created
                          ; (Section 3.3)
  2 => uint,              ; version of the home record of this binding
  ? 3 => true,            ; release: the device deletes this binding
  ? 4 => uint .ge 512,    ; largest message in bytes that the device accepts,
                          ; default 512
  ? 5 => 0 / 1 / 2,       ; result of a local claim (Section 8.7)
  * ext-key => any,
}
ctl-down = {
  ? 1 => true,            ; rekey: start a key update (Section 8.5)
  ? 2 => home-record,     ; change of server or of server key (Section 8.6)
  ? 3 => bstr .size 16,   ; claim code, only in the local claim (Section 8.7)
  * ext-key => any,
}
home-record = {
  1 => uint,              ; version, strictly increasing per binding
  2 => server-name,
  3 => [1*2 bstr],        ; accepted CRED_R values (Section 8.1)
  * ext-key => any,
}
```

A `ctl-down` in a response has the same effect as in a request. The
device processes a control request under the duplicate rule of
Section 5.4. The device needs no Echo for a control request. A home
record carries a version, and a repeated rekey is harmless.

The device sends a control request in these cases:

- In the combined request of every handshake (Section 8.2).
- When a context set becomes active (Section 8.2).
- After a reboot, and after a time without a verified response
  (Section 3.3).
- To release a binding (Section 8.6).


## 6. Gateway and Server Interface

A gateway talks to a server with HTTP [RFC9110] over TLS 1.3 [RFC9846]
on TCP port 443. The server MUST support HTTP/1.1 [RFC9112] and SHOULD
support HTTP/2 [RFC9113]. All resources are below `/.well-known/courier`
[RFC8615] on the host `server-name`:

| Resource | Method | Use |
|----------|--------|-----|
| `/.well-known/courier` | GET | Consent (Section 6.1) |
| `/.well-known/courier/sync` | POST | Sync (Sections 6.2 to 6.4) |
| `/.well-known/courier/wait` | POST | Wait (Section 6.8) |
| `/.well-known/courier/blob/...` | GET | Blobs (Section 7.2) |

Request and response bodies are CBOR with the media type
`application/cbor`.

A gateway MUST NOT send credentials, cookies, a client certificate or an
identifier of itself. A gateway MUST NOT follow redirects on these
resources. A gateway MUST NOT send a sync request or a wait request as
TLS early data.

### 6.1. Discovery and Consent

A gateway learns a `server-name` only from the `info` of a device. Any
BLE node can send any name. Before a gateway sends data that comes from
a device to a host, it MUST complete the consent check for this name:

1. The gateway resolves the name to addresses with DNS [RFC1034]
   [RFC1035] (A and AAAA records).
2. The gateway MUST discard the addresses of the following three kinds.
   The operator of a gateway MAY switch this filter off for a private
   deployment. The gateway connects to an address that it checked,
   without a second resolution.
    - Addresses in a block of the IANA special-purpose address
      registries [RFC6890] that does not have the value True for
      "Globally Reachable".
    - Multicast addresses.
    - Addresses in the prefixes of the interfaces of the gateway.
3. The gateway opens a TLS 1.3 connection with the name in SNI. It MUST
   validate the certificate chain against the trust store of its
   platform. It MUST match the certificate with `server-name` per
   [RFC9525].
4. The gateway sends `GET /.well-known/courier` and expects status 200
   with a `consent` body.

Steps 1 to 3 apply to every connection that the gateway opens to a
server, including the connections for sync, for wait and for blobs.

```cddl
consent = {
  0 => [+ uint],          ; supported Courier versions
  1 => server-name,       ; MUST equal the requested name
  ? 2 => uint .ge 300,    ; validity in seconds, default 86400, at most 604800
  ? 3 => true,            ; the server offers blobs (Section 7.2)
  ? 4 => true,            ; the server offers wait (Section 6.8)
  * ext-key => any,
}
```

The check succeeds if all four steps succeed, key 1 equals the name and
key 0 contains a version that the gateway supports. The gateway caches a
success for the validity time. It caches a failure for 5 minutes and
doubles this time for each further failure, up to 24 h. A network fault
or a captive portal then blocks a valid name only for a short time.

Limits for new names:

- A gateway MUST NOT run more than 10 failed checks for new names per
  hour. It MUST NOT run more than 30 checks for new names per hour in
  total.
- The following limit applies if the platform of the gateway provides
  the public suffix list. The gateway SHOULD NOT check more than 2 new
  names of one registrable domain per hour.
- If more new names wait than the limits allow, the gateway selects the
  next name at random among them.

A BLE node that presents many names can still use up the limits of the
gateways near it (Section 8.8).

Before the check succeeds, a host receives at most one TLS handshake and
one GET request without device data per cached failure time. A host that
does not run Courier never receives device data. The trust anchor of the
check is the Web PKI of the gateway platform. A statement that only a
key of the server signs is not sufficient ([RATIONALE]).

An offline gateway cannot run the check. It MAY store uplinks for a name
without a cached success in a separate part of its cache (Section 6.7).
It MUST complete the check before it forwards them.

A gateway keeps the names that passed the check per hint, at most 4 per
hint, and removes the least recently used name first. It also keeps the
names with a cached failure per hint for the failure time.

This section has open issues (Appendix D, D-9).

### 6.2. Sync

A sync is one `POST /.well-known/courier/sync` with a `sync-request`
body. The server answers with status 200 and a `sync-response` body.

```
Device               Gateway                             Server
  | advertisement       |                                   |
  | ------------------> |                                   |
  | MSG info            |                                   |
  | ------------------> | consent check, if no success      |
  |                     | is cached (Section 6.1):          |
  |                     | GET /.well-known/courier -------> |
  |                     | <------------------ 200, consent  |
  | MSG uplink          |                                   |
  | ------------------> | POST /.well-known/courier/sync    |
  |                     |   sync-request:                   |
  |                     |   sightings, uplinks -----------> |
  |                     |                                   |
  |                     |   sync-response:                  |
  |                     | <----------- up-results, downlinks|
  | MSG downlink        |                                   |
  | <------------------ |                                   |
  |                     |                                   |

          Figure 10: Sync of an Online Gateway in a Session
```

An offline gateway stores the uplinks and sends the sync later
(Section 6.5). It then delivers the downlinks in a later session.

A gateway sends a sync to a server in these cases:

- It holds a complete uplink for this server and is online. During a
  session it sends the sync at once and does not wait for further
  uplinks longer than 100 ms.
- It hears an EID for the first time and the hint matches a cached name
  of this server. It repeats the sighting of the same EID only after the
  interval of key 3 of the response. A gateway at a fixed location
  SHOULD collect such sightings for up to 2 s.
- It has a location for an EID. In the last interval of key 3, it sent
  no location for this EID to this server (Section 6.3). A sighting
  without a location does not delay this sync.
- The server announced a response (status 2, Section 6.4).
- It comes online after it was offline.
- It wants downlinks to carry before it goes offline.

An EID that the gateway read from `info` counts as heard at the time of
the session. This also applies if the gateway did not receive the
advertisement of this EID. The other entries of the device then get the
same location and RSSI as the advertised one.

A gateway SHOULD keep the connection to a server open while devices of
this server are in range. A new connection costs a DNS lookup and
several round trips. The time in which a device is in range can be a few
seconds ([RATIONALE]).

A gateway separates all its state by `server-name`. A gateway MUST send
to a server only sightings and uplinks that belong to this server:

- An uplink belongs to the server that the entry of its MSG frame names
  in `info`.
- A sighting belongs to every cached name of its hint. The gateway MUST
  NOT add RSSI or location to a sighting unless it read the name from
  the `info` of the device with this EID.

### 6.3. Sync Request

```cddl
sync-request = {
  0 => 1,                 ; Courier version
  ? 1 => [+ sighting],
  ? 2 => [+ uplink],
  ? 3 => uint,            ; largest sum of downlink message bytes that the
                          ; gateway accepts, default 16384
  ? 4 => uint,            ; carry time in seconds, default 0, at most 86400
                          ; (Section 6.6)
  * ext-key => any,
}
sighting = {
  1 => eid,
  2 => age,
  ? 3 => int,             ; RSSI in dBm
  ? 4 => location,
  * ext-key => any,
}
uplink = {
  1 => eid,               ; EID that the entry had in info
  2 => age,
  3 => msg,
  * ext-key => any,
}
age      = uint / null    ; seconds since the gateway received it, null if unknown
location = [int, int] / [int, int, uint]
                          ; latitude, longitude in 1e-4 degrees (WGS 84),
                          ; accuracy in metres
msg      = bstr .size (4..1152)
```

The gateway sends one sighting per EID and server, with the most recent
values. The one exception is a location that waited for the sync (see
below). It omits the sighting of an EID for which the request contains
an uplink, unless the sighting has a location.

`age` needs no correct clock in the gateway. The server treats `age`,
RSSI and location as untrusted statements. It gives them to the
application and uses none of them for the EID window (Section 3.3).

The carry time states how long the gateway can hold downlinks and
deliver them without Internet access. A gateway sets it to the time
until it expects its next sync. A gateway that stays online sets 0 or
omits the key.

The report of a location is OPTIONAL for a gateway. A gateway MUST NOT
send its location without the consent of its operator. The operator sets
a precision for each `server-name`:

| Precision | Coordinates | Accuracy |
|-----------|-------------|----------|
| none | No location. | |
| coarse | Multiples of 1e-2 degrees, about 1 km. | Omitted. If the gateway knows its position only to more than 1000 m: the value, rounded up to a multiple of 1000. |
| exact | 1e-4 degrees. | As the gateway knows it. |

A gateway MUST apply the precision of the server that receives the
request. It MUST NOT take the precision from a statement of a device or
of a server. A gateway on a personal device MUST have the precision
"none" for all servers by default. It MUST NOT send more than "coarse"
to a server that its operator did not select by name. It SHOULD offer
for selection only servers to which it forwarded an uplink.

A gateway that moves adds a location only if it measured the position at
most 30 s before or after it received the EID. The gateway MUST then
send the `age` and the RSSI of this reception, so `age` is also the age
of the location. Without such a position the gateway sends the sighting
without a location. It MUST NOT send an older position in its place.
This rule does not apply to a gateway at a fixed place whose operator
configured the position.

A gateway can receive the EID again before the sync, for example while
it is offline, and have no position for this later reception. It then
MAY send the sighting of the last reception with a location. The
condition is that the server did not get this location or a later one
for this EID. The interval of key 3 begins at this reception, so that
the server also gets the later one.

A gateway on a personal device SHOULD measure its position at most once
per session.

The accuracy is the radius in metres that the positioning system of the
gateway states. It does not include the distance between gateway and
device.

Appendix C defines a profile for distance and position. It gives rules
for the RSSI value and adds a distance that the gateway measured with
Bluetooth Channel Sounding.

A server MUST accept a request body of at least 65536 bytes. The items
are independent. A gateway with more data sends several requests.

This section has open issues (Appendix D, D-24).

### 6.4. Sync Response

```cddl
sync-response = {
  ? 1 => [+ up-result],
  ? 2 => [+ downlink],
  ? 3 => uint,            ; least time in seconds between two sightings of
                          ; the same EID to this server, default 900
  ? 4 => [+ blob-hint],   ; Section 7.5
  * ext-key => any,
}
up-result = [msg-id, status]
status    = 0 / 1 / 2     ; 0 = delete, 1 = keep and send again later,
                          ; 2 = delete, a response follows
msg-id    = bstr .size 8
downlink = {
  1 => [+ tag],           ; the message is for a device with one of these tags
  2 => msg,
  3 => uint,              ; TTL in seconds, at most 86400
  ? 4 => true,            ; wake: connect to deliver (Section 4.6)
  ? 5 => msg-id,          ; the message is the response to the uplink with
                          ; this identifier
  * ext-key => any,
}
tag       = bstr .size 8
blob-hint = [bstr .size 16, uint]   ; blob-id, size in bytes
```

The server returns one `up-result` per uplink of the request. It returns
status 0 for an uplink that it processed, that is a duplicate, or that
it rejected. The gateway learns no reason. Status 1 states that the
server did not process the uplink, for example because it did not look
at it or could not store the result. Status 2 states that the server
accepted the uplink and that the response is not ready.

A gateway keeps an uplink until it receives status 0 or 2 for it or the
uplink TTL ends. It sends a sync request again only if the connection
fails before the response arrives. After status 2, a gateway whose
session with the device is still active sends a further sync after 2 s.
This sync has a sighting of the EID. The gateway sends at most two such
syncs per session. The sighting interval of key 3 does not apply to this
sync.

A gateway handles a `downlink` as follows:

- It stores the downlink under the `server-name` of this connection
  until the TTL ends.
- It MUST deliver the downlink only in a session with a device that
  lists this `server-name` in `info`. The target is the entry with this
  name whose EID has a tag in key 1. If key 5 is present, a second entry
  is also a target. It is the entry with this name from which the device
  offered an uplink with this `msg-id` in the same session.
- If a session with such a device is active, it sends the message at
  once.
- It sends a downlink at most once per session and at most 3 times to
  the same EID. After an ACK, the downlink is no reason to connect to
  this EID again. The gateway does not delete the downlink after an ACK,
  because it cannot know that the genuine device sent the ACK.

The response to an uplink of the same request is a `downlink` like any
other, with key 5. Key 5 lets a gateway that carried an uplink deliver
the response when the device offers the same uplink again. This delivery
works after any number of EID changes (Section 6.6).

The server SHOULD answer a sync within 2 s. If the processing of an
uplink takes longer, the server returns status 2 for it and gives the
response later (Section 6.6).

HTTP status codes:

| Status | Meaning | Gateway action |
|--------|---------|----------------|
| 200 | Sync accepted | Process the body. |
| 400 | Malformed request or unsupported version | If the request had more than one item, send each item in its own request. Discard an item that gets 400 alone. Repeat the consent check before the next sync. |
| 413 | Body too large | Split the request. |
| 429, 503 | Overload | Wait for the time in `Retry-After`, or 60 s without it. Keep the uplinks. |
| other, or a body that does not parse | Failure | Keep the uplinks. Retry after 60 s, doubling up to 1 h. |

This section has open issues (Appendix D, D-18 and D-23).

### 6.5. Forwarding Rules

1. A gateway that is online during a session forwards each complete
   uplink in a sync at once. It writes the downlinks of the response to
   the device if the session is still active. Otherwise it stores them
   until their TTL ends.
2. A gateway that is offline stores the uplink and sends it at its next
   sync. The uplink TTL in the gateway is 24 h.
3. A gateway never returns an uplink to a device and never sends an
   uplink to another gateway. Relay between gateways is not part of this
   protocol (see [RFC9171] for a protocol with that function).
4. A gateway does not compare messages of different devices and does not
   remove duplicates across sessions. The exception is identical
   `msg-id` values for the same server in its own cache.

### 6.6. Server Rules for Downlinks

The server holds each downlink request until it verifies the response or
abandons the request. The server holds each response to an uplink in the
response cache (Section 5.4). It gives copies to gateways under these
rules.

**Pending downlinks.** A downlink request is pending from its release
until the server verifies the response or abandons the request. A
response to an uplink is pending from the moment at which the server
stored it until the server put it into one sync response. After that the
server gives the response only for a copy of the uplink.

**Responses.** For each uplink in a sync request that the server
verifies or processed before, the server puts the stored response into
the sync response. The `downlink` carries the `msg-id` of the uplink as
received in key 5 and the tag of the reported EID in key 1. The server
SHOULD set `wake`. The server does this for every copy of the uplink
during the retention time of the response. It adds no tag of another
EID, so a copy of an uplink gives the sender no new knowledge about the
device.

A gateway that delivers an uplink late holds the response under key 5.
The device offers an uplink again until it verifies the response
(Section 4.5). The gateway recognizes the uplink by its `msg-id` and
writes the response in the same session. This path needs no knowledge of
future EIDs. For a handshake without a context the EID is `EID_hs`,
which does not change, so the tag also stays valid.

**Online gateway.** A sync request can contain a sighting or an uplink
whose EID resolves to a device (Section 3.3). Such a request is evidence
that the gateway is near the device or was near it. The server puts the
pending downlinks of this device into the response, with the tag of the
reported EID. This is the normal path. It needs no earlier contact
between this gateway and the server.

**Offline gateway.** If the request has a carry time above 0, the
gateway states that it can deliver later without Internet access. For a
device whose EID the gateway reported in this request, the server MAY
add tags of later EIDs to the pending downlinks. With the counter value
n' of the reported EID, the tags cover the counter values from n' to
n' + ceil((age + carry time) / 900 s) + 2. The following limits apply:

- The server MUST NOT add such tags unless the reported EID resolves in
  the window of Section 3.3. The server therefore gives no such copy for
  an EID that is more than 96 counter values (24 h) older than the
  newest evidence.
- A downlink has at most 98 tags. They cover 24 h. If the formula gives
  more counter values, the server omits the highest ones.
- The server gives at most 8 such copies of one message in 6 h. It gives
  at most 2 of them to one source prefix (IPv4 /24, IPv6 /48).
- The server SHOULD offer a setting per device that disables this path
  or reduces the cover.

The server never sends a future EID. A gateway that holds tags can
recognize the device when it hears the device during the covered time.
It cannot compute the EIDs in advance, so it cannot report sightings or
request downlinks for a device that it does not hear. A party that
relays an advertisement in real time can still do both. Section 8.9
states what the tags reveal.

**Abandoning.** The application on the server defines when the server
abandons a request. An abandoned request can still reach the device
until the device processed a request with a higher index (Section 5.5).
A server that needs certainty sends a further request and waits for its
response.

**Limits.** The server SHOULD limit sync requests per source address and
SHOULD limit the stored state per device. The server MUST complete the
OSCORE or EDHOC verification of an uplink before it does work that is
more costly than this verification.

### 6.7. Gateway Caches

A gateway SHOULD keep its cache in non-volatile memory.

| Limit | Default |
|-------|---------|
| Share of the cache for one `server-name` | 25 % |
| Share for all names without a successful consent check | 10 % |
| Uplinks per EID | 8 |
| Uplinks per session | 16 |
| Uplink TTL | 24 h |
| Downlink TTL | from the server, at most 24 h |

A gateway MUST discard entries whose TTL ended. If the cache is full,
the gateway removes the oldest entry of the `server-name` that uses the
largest share. Under the rule of Section 4.3, a gateway that cannot
store an uplink sends NACK with reason 1 in place of the ACK.

### 6.8. Wait

Wait is OPTIONAL for gateways and servers. It shortens the time until a
downlink request reaches a device that is near a gateway that is online.
Without it, the gateway asks for the downlinks of a device again only
after the sighting interval (Section 6.4).

The gateway sends `POST /.well-known/courier/wait` with the EIDs that it
hears. The server holds the request open. It answers when a downlink
request for one of the devices is pending, or after 50 s.

```
Device               Gateway                             Server
  | advertisement       |                                   |
  | ------------------> | POST /.well-known/courier/wait    |
  |                     |   wait-request: EIDs -----------> |
  |                     |                                   | the application
  |                     |                                   | sends a request
  |                     | <------ 200, sync-response:       |
  |                     |         downlink                  |
  | connection          |                                   |
  | <------------------ |                                   |
  | MSG downlink        |                                   |
  | <------------------ |                                   |
  | MSG response        |                                   |
  | ------------------> | POST /.well-known/courier/sync -> |
  |                     |                                   |

          Figure 17: A Downlink Request during a Wait
```

```cddl
wait-request = {
  0 => 1,                 ; Courier version
  1 => [+ near],          ; at most 1000 entries
  ? 3 => uint,            ; downlink budget as in the sync-request
  * ext-key => any,
}
near = {
  1 => eid,
  ? 2 => [+ msg-id],      ; downlink requests that the gateway holds for this
                          ; EID, at most 16
  * ext-key => any,
}
```

**Use.** A server that offers the resource sets key 4 of `consent`. A
gateway MUST NOT send a wait request to a server whose `consent` does not
contain this key. A gateway that does not know the key ignores it
(Section 2.4). Sync does not change for a server or a gateway with or
without wait.

**Gateway.** The following rules apply:

- A gateway MUST NOT have more than one open wait request per
  `server-name`.
- A wait request contains only EIDs that the gateway received in the last
  60 s and whose hint matches a cached name of this server. If more than
  1000 EIDs match, the gateway selects the most recent ones. Without
  such an EID the gateway sends no wait request.
- Key 2 contains the `msg-id` of each downlink without key 5 that the
  gateway holds for this server and that has the tag of this EID. If the
  gateway holds more than 16, it selects the most recent ones.
- A wait request does not replace the sighting of an EID in a sync. It
  MUST NOT contain a location, an RSSI value or an identifier of the
  gateway.
- When the gateway receives a new EID that belongs into the wait request,
  it SHOULD cancel the open request and send a new one. It MUST NOT
  start two wait requests to one server within 2 s.
- After status 200 or 204 the gateway sends the next wait request under
  the same rules.
- A gateway that stored no downlink of an answer with status 200, for
  example because its cache is full, treats the answer as a failure.
- A wait request has at most 65536 bytes. If it is larger, the gateway
  omits the EIDs that it received least recently.
- A gateway that goes offline cancels its wait requests.

**Server.** The server resolves each EID in the window of Section 3.3
when the request arrives. It MUST NOT use a wait request as evidence for
the EID window, and it SHOULD NOT store it as a sighting. It ignores
an EID that does not resolve. It gives the gateway no information about
which EIDs resolved.

The server answers with status 200 and a `sync-response` (Section 6.4)
that contains only key 2, or with status 204 and no body. These rules
apply:

- The response contains pending downlink requests (Section 6.6) of the
  resolved devices, each with the tags of EIDs that the wait request
  named. It MUST NOT contain tags of other EIDs. It MUST NOT contain a
  response to an uplink.
- The server omits a downlink request whose `msg-id` is in key 2 of each
  EID of this device in the wait request.
- If such a downlink request is pending when the wait request arrives,
  the server answers at once.
- If a downlink request becomes pending while several wait requests name
  its device, the server answers one of them. It SHOULD select this one at
  random. If the server did not verify the response 5 s later, it
  answers all other open wait requests that name the device. A downlink
  request that the server already gave in a sync response is treated as
  if it had answered a wait request at this time.
- The server answers with status 204 if 50 s passed without a downlink
  request.
- The server MUST limit the open wait requests in total and SHOULD limit
  them per source address. It answers a request above a limit with
  status 503 or 429.

The answer changes no state of the downlink request. The server also
gives the request to each later sync that reports the device.

**Failures.** The status codes 400, 413, 429 and 503 have the meaning of
Section 6.4. After a failure, or a status other than 200 and 204, the
gateway waits before the next wait request. This time is the value of
`Retry-After`. Without this header it is 10 s and doubles with each further
failure up to 1 h. The gateway multiplies it with a random factor from
0.5 to 1.5. A failure of a wait request MUST NOT delay a sync or
invalidate the consent check.

A server that stops or that cannot hold the request SHOULD answer with
503. An HTTP client or proxy on the path can end an idle request early.
The gateway treats this as a failure.


## 7. Blob Transfer

Blob transfer is OPTIONAL for devices, gateways and servers. It carries
large immutable data, for example a firmware image, to devices. The data
does not pass through OSCORE. Device and gateway verify the data by
hash. A server names the blob to a device in an OSCORE-protected
message, so the device knows the correct hash from a trusted source. The
server MUST put the `blob-id` and the size of the blob in bytes into
this message. Gateways can store a blob once and serve it to many
devices.

A message can carry about 1 kB per round trip to the server. Without
blob transfer, a device loads large data with block-wise transfer inside
OSCORE (Section 5.1). A server that offers blobs SHOULD also offer them
that way, so that a device does not depend on gateways with blob
support.

### 7.1. Format

- A blob has at most 1,048,576 bytes.
- A block is 4096 bytes. The last block MAY be shorter.
- `block-hash` = SHA-256(block)[0..15].
- `blob-map` = the block hashes in order, 16 bytes each, at most 4096
  bytes.
- `blob-id` = SHA-256(blob-map)[0..15].
- Unit 0 is the blob map. Unit u, for u >= 1, is block u - 1.
- The device computes the length of each unit from the size of the blob.
  A unit is complete when the device holds all its bytes.

The creator of a blob with confidential content MUST encrypt the blob
before it computes the hashes. The key reaches the device in an
OSCORE-protected message. Encryption and the meaning of the content are
outside this section (Appendix A defines them for firmware).

### 7.2. Server Resources

```
GET /.well-known/courier/blob/<id>/map     -> blob-map
GET /.well-known/courier/blob/<id>/data    -> all blocks, concatenated
```

`<id>` is the `blob-id` in 32 lowercase hexadecimal digits. The media
type is `application/octet-stream`. The representations never change. A
server that offers blobs MUST support range requests on `data`
([RFC9110] Section 14).

A gateway fetches a blob only from a server that passed the consent
check and whose `consent` has key 3. It MUST verify the map against the
`blob-id` and each block against the map before it stores or sends them.

### 7.3. Frames

BLOB-WANT (CTRL code 4, device to gateway):

```
header(0x44)  entry:uint8  blob-id:16 bytes  first:uint16
              bitmap:1..32 bytes

 +--------+-------+---- ... ----+-------+-------+--- ... ---+
 |  0x44  | entry |   blob-id   |     first     |  bitmap   |
 +--------+-------+---- ... ----+-------+-------+--- ... ---+

                 Figure 11: BLOB-WANT Frame
```

Bit 7 of the first bitmap byte stands for unit `first`, the next bit for
unit `first` + 1, and so on. A bit that is 1 requests the unit. A new
BLOB-WANT replaces the previous one. `entry` is an entry index of `info`
and names the server from which the gateway fetches.

BLOB-STATUS (CTRL code 5, gateway to device):

```
header(0x45)  blob-id:16 bytes  state:uint8
state: 0 = units follow, 1 = fetch in progress, 2 = not available,
       3 = refused

 +--------+---- ... ----+-------+
 |  0x45  |   blob-id   | state |
 +--------+---- ... ----+-------+

    Figure 12: BLOB-STATUS Frame
```

BLOB data (type 2, gateway to device):

```
header(0x80)  unit:uint16  offset:uint16  data

 +--------+-------+-------+-------+-------+---- ... ----+
 |  0x80  |     unit      |    offset     |    data     |
 +--------+-------+-------+-------+-------+---- ... ----+

               Figure 13: BLOB Data Frame
```

`offset` is the position of `data` in the unit. The frames belong to the
blob of the last BLOB-WANT. The gateway sends the frames of a unit in
the order of their offsets. BLOB frames have no ACK.

Blob transfer needs an ATT_MTU of at least 185. With ATT_MTU 247 a frame
carries 239 bytes of data and a block needs 18 frames.

This section has open issues (Appendix D, D-28).

### 7.4. Device Rules

1. The device sets `BLOB_WANTED` while it needs units and its budget
   allows a transfer. The default budget is 4 blob sessions per hour. A
   session in which the device received no complete unit does not count.
   `BLOB_WANTED` does not change the advertising interval.
2. In a session, the device first completes the exchange of Section 4.4
   up to its END. It then sends BLOB-WANT.
3. The device MUST request unit 0 first and MUST verify it against the
   `blob-id`.
4. The device MUST verify each block against the map before it marks the
   block as received. It SHOULD verify the block in RAM before it writes
   the block to non-volatile memory.
5. The device MUST store which blocks it holds in non-volatile memory.
   Verified blocks stay valid across sessions and gateways.
6. The device discards an incomplete unit when a frame of another unit
   arrives or the session ends. It requests the unit again. An
   incomplete unit is not a failure, because the link can lose frames.
   After 2 complete units that fail verification in one session, the
   device MUST disconnect.
7. The session ends 5 s after the last verified unit, after 120 s in
   total, or when the device holds all units. A BLOB-STATUS with state 1
   extends the 5 s limit by 10 s, once per session. The device processes
   messages that arrive during blob transfer under Section 4.4.
8. The device SHOULD request at most 32 units per BLOB-WANT and SHOULD
   start at a random missing unit (Section 8.9).

### 7.5. Gateway Rules

A gateway that does not offer blob transfer answers BLOB-WANT with
state 3. Messages have priority over blob data in a session.

| Limit | Default |
|-------|---------|
| Blob cache, separate from the message cache | 16 MiB |
| Share for one `server-name` | 2 MiB |
| Retention after last use | 7 days |
| Bytes fetched per `server-name` | 4 MiB per hour |
| Blob requests per `server-name` that end with state 2 or with a failed verification | 4 per hour |
| Fetch on a metered network | Only with consent of the operator |

The gateway never removes a message to make room for a blob. The gateway
removes the least recently used blob first. At a limit the gateway
answers BLOB-WANT with state 3.

An online gateway that does not hold the requested units sends
BLOB-STATUS with state 1. It fetches the map and the requested blocks
with range requests and sends each unit as soon as it verified the unit.
It SHOULD then fetch the rest of the blob, because devices of one
product usually request the same blob. A `blob-hint` in a sync response
names a blob that the gateway MAY fetch in advance. It names no device.

This section has open issues (Appendix D, D-28).


## 8. Security

### 8.1. Credentials and Provisioning

Device and server authenticate each other with static Diffie-Hellman
keys on P-256. No pre-shared symmetric key exists. The server database
holds no long-term secret of a device. It holds the context sets. A leak
of the database exposes the traffic of each context set until the next
key update (Section 8.8). It does not let the attacker pass a later
handshake as the device.

| Stored in the device | Size | Note |
|----------------------|------|------|
| Static P-256 key pair | 64 bytes | Generated in the device. The private key never leaves it. |
| `CRED_I` | about 107 bytes | CWT Claims Set (CCS) [RFC8392] with `sub`, `kid` and the public key as COSE_Key [RFC9052] ([RFC9528] Section 3.5.2). `kid_I` is 8 random bytes. |
| Home record per binding | about 99 bytes per `CRED_R` plus the name | Section 5.6. `CRED_R` is a CCS of the server. Its `kid_R` is 1 byte. |
| Hash of the claim code | 32 bytes | SHA-256 of a random 16-byte code (Section 8.7). |
| Claim permission | 1 bit | Set at manufacture. No message changes it (Section 8.7). |

The device SHOULD keep the private key and the contexts in
hardware-protected storage where it exists. The device MUST NOT use the
static key pair for any purpose other than EDHOC.

The operator of a server receives `CRED_I` for each device, for example
from the manufacturer or from the previous owner. The list of
credentials is not secret. Its integrity is necessary, because the
server accepts exactly the devices in the list. The server removes a
credential to revoke a device.

The owner receives the claim code and SHA-256(`CRED_I`) with the device,
for example on a label. The encoding of the label is outside this
document.

### 8.2. Handshake

Courier uses EDHOC [RFC9528] with these fixed parameters:

| Parameter | Value |
|-----------|-------|
| Method | 3 (static DH keys on both sides) |
| Cipher suite | 2 (AES-CCM-16-64-128, SHA-256, P-256). A device and a server MUST support it. `SUITES_I` = 2. |
| Initiator | Always the device |
| `ID_CRED_I`, `ID_CRED_R` | `kid` only. The protocol permits the credential by value only in the local claim. |
| `C_I` | An integer from -24 to 23, which EDHOC encodes in one byte. The device selects a value that no other handshake session of the device uses ([RFC9668] Section 4.1.1). A device with one binding uses 0. |
| `C_R` | 4 random bytes, unique among the sessions of the server |
| EAD | Not used. A receiver ignores non-critical EAD items. |
| `message_4` | Not used ([RFC9668] Section 3.3.1 excludes it). |

A server MAY also support cipher suites 0 and 3. This document defines
no use for them.

The messages travel as CoAP messages per [RFC9528] Appendix A.2 and
[RFC9668]:

```
Device (Initiator)                                Server (Responder)
  |                                                              |
  | POST /.well-known/edhoc                                      |
  |   Content-Format 65, payload: true || message_1              |
  | -----------------------------------------------------------> |
  |                                                              |
  |           2.04, Content-Format 64, payload: message_2        |
  | <----------------------------------------------------------- |
  |                                                              |
  | verify message_2 against the pinned CRED_R                   |
  |                                                              |
  | POST /.well-known/courier                                    |
  |   EDHOC option, OSCORE option (kid = C_R)                    |
  |   payload: message_3 || OSCORE ciphertext of ctl-up          |
  | -----------------------------------------------------------> |
  |                                                              |
  |                               verify, store context, process |
  |                                                              |
  |           2.04, OSCORE-protected, payload: ctl-down          |
  | <----------------------------------------------------------- |
  |                                                              |
  | verify, context becomes active                               |

                 Figure 14: Handshake Messages
```

1. The device MUST verify `message_2` against the `CRED_R` values of the
   home record before it sends `message_3`. DNS, the gateway and the
   consent check are not inputs to this decision.
2. The third message is the combined request of [RFC9668]. Its OSCORE
   part is a control request (Section 5.6) and uses the base context
   (Section 8.4).
3. The context set becomes active in the device when the device verifies
   the OSCORE response to the combined request. At this moment the
   device MUST queue a new control request under the new context set.
   Uplinks that the device protected before keep their bytes and their
   old context.
4. The server stores the context set when it verifies the combined
   request. It protects downlinks with a context set only after it
   verified an uplink of that set with an index (Section 8.4).

EDHOC protects the identity of the device against active attackers and
the identity of the server against passive attackers. The server name is
public in this protocol.

Message sizes (Appendix B): `message_1` 63 bytes, `message_2` 56 bytes,
combined request 80 bytes with a `ctl-up` of 7 bytes. Each fits one
frame at ATT_MTU 87 or more.

This section has open issues (Appendix D, D-8).

### 8.3. Handshake over Store-and-Forward

A handshake can take days, because each message can wait in a gateway.
[RFC9528] leaves the lifetime of handshake state to the transport. This
section defines it. "Handshake session" is the EDHOC session. It is not
the BLE session of Section 4.4.

```
Device                    Gateways                        Server
  |                           |                              |
  | message_1                 |                              |
  | ------------------------> | store, sync later            |
  |                           | ---------------------------> |
  |                           |      create session,         |
  |                           |      store message_2         |
  |                           |                              |
  |                           |   downlink: message_2,       |
  |                           |   tag of EID_hs, key 5       |
  |                           | <--------------------------- |
  | message_1 (same bytes)    |                              |
  | ------------------------> |                              |
  | message_2                 |                              |
  | <------------------------ |                              |
  | verify message_2          |                              |
  |                           |                              |
  | combined request          |                              |
  | ------------------------> | store, sync later            |
  |                           | ---------------------------> |
  |                           |      verify both parts,      |
  |                           |      commit session          |
  |                           |                              |
  |                           |   downlink: response,        |
  |                           |   tag of EID_hs, key 5       |
  |                           | <--------------------------- |
  | combined request          |                              |
  | (same bytes)              |                              |
  | ------------------------> |                              |
  | response                  |                              |
  | <------------------------ |                              |
  | verify, context is active |                              |

    Figure 15: Unprotected Handshake Through Offline Gateways
```

Each of the three transfers in the figure can use a different gateway.
Hours or days can pass between two transfers.

A handshake is unprotected when the binding has no active context, or in
the recovery of Section 8.5. `message_1` and `message_2` then travel
without OSCORE, and the device uses `EID_hs` for them. Otherwise the
handshake is a key update (Section 8.5).

Device rules:

- A binding has at most one handshake session. Its lifetime is 72 h from
  the creation of `message_1`. After that the device deletes the
  handshake session and MAY start a new one.
- The device MAY replace the handshake session earlier. The condition is
  that the combined request entered HANDED-OFF at least 3 times and that
  24 h passed since the first of these entries. The server can lose its
  side of the session (see below), and the device cannot detect that.
- The handshake messages are uplinks under Section 4.5. The device
  offers identical bytes again. It MUST NOT create a second `message_3`
  for the same `message_1`.
- `message_1` of an unprotected handshake is complete when the device
  verified `message_2` and stored the combined request.
- The device discards a `message_2` that fails verification and keeps
  the handshake session ([RFC9528] Section 9.7 permits this). After 2
  such failures in one BLE session the device disconnects.
- The device ignores a `message_2` that arrives after it created
  `message_3`.
- An EDHOC error message and an unprotected CoAP error response do not
  end the handshake session.
- The device MUST keep the handshake state after the end of a BLE
  session. The device SHOULD keep it across a reboot.

Server rules:

- The server keeps the session of a `message_1` under
  SHA-256(`message_1`) with the time of its creation. For a copy it
  returns the stored `message_2` with the token of the copy. It deletes
  a session without a verified combined request after 96 h.
- The server finds the session of a combined request by `C_R`. It
  applies Section 5.4 to the combined request, with `C_R` in place of
  the index.
- If `message_3` or the OSCORE part of a combined request fails
  verification, the server MUST discard the request. The server MUST
  then keep the session in the state before `message_3`. It sends no
  EDHOC error message. The server commits the session, which means that
  it stores the context set and records the request as processed, only
  when both parts verified. The commit is one atomic step.
- The server SHOULD accept at most 16 failed combined requests per
  session and source prefix (IPv4 /24, IPv6 /48) in one hour. It MUST
  delete a session after 2^20 failed combined requests in total.
- In a key update the server MUST check that `ID_CRED_I` in `message_3`
  names the device whose context protected `message_1`.
- The order rule: the server MUST create NEXT (Section 8.5) from a
  verified combined request only if the session of this request is the
  newest. The server compares the sessions by creation time. The other
  sessions are those of the NEXT and the CUR that the server holds for
  this device. If the session of the request is not newer than both, the
  server deletes the session and sends no response. When the server
  creates NEXT, it deletes the older sessions of key updates of this
  device.
- For unprotected handshakes the server SHOULD limit pending sessions to
  1000 per source prefix and SHOULD have a limit for all prefixes
  together. At the limit of a prefix it removes the oldest session of
  this prefix. At the total limit it removes the oldest session of the
  prefix with the most sessions. The source is the address of the
  gateway. The TLS connection shows that this address is reachable.

The rule for a failed `message_3` deviates from [RFC9528] Section 5.4.3,
which requires the abort of the session. Any gateway can deliver a
changed copy of the combined request before the genuine copy. With the
abort, one changed byte ends the handshake, and the device waits for the
lifetime of its session. [RFC9528] Section 9.7 lets an implementation
ignore a message that is likely forged. [RFC9528] Section 9.1 bases a
part of its analysis on the abort. The limit of 2^20 failures replaces
the abort. With authentication tags of 64 bits, the probability that a
forged combined request passes is then at most 2^-44 per session. This
bound is an inference and is part of the review that Section 2.3
requires.

The order rule stops a combined request that a gateway held back. Such a
request cannot replace the context set of a handshake that the device
completed later.

A pending session needs about 200 bytes in the server. An attacker with
many addresses, or an attacker behind the same address prefix as honest
gateways, can evict pending sessions and so delay first handshakes. If
the server evicted the session of a device, the device gets no response
to its combined request. The device can replace the handshake session
after 24 h and 3 offers of the combined request (device rules above).
This attack does not affect devices with an active context, because the
server authenticates their key updates before it creates a session.

A manufacturer or installer SHOULD complete the first handshake before
the owner receives the device. With offline gateways a first handshake
needs three transfers in sequence.

This section has open issues (Appendix D, D-2 and D-3).

### 8.4. Security Contexts

OSCORE parameters: AEAD AES-CCM-16-64-128, HKDF SHA-256 [RFC9053]. The
keys of a context set come from the EDHOC exporter ([RFC9528]
Section 4.2.1 and Appendix A.1):

```
Master Secret = EDHOC_Exporter(0, h'', 16)
Master Salt   = EDHOC_Exporter(1, h'', 8)
K_eid         = EDHOC_Exporter(TBD1, h'01', 16)
K_kid         = EDHOC_Exporter(TBD1, h'02', 16)
```

TBD1 is an exporter label that is not assigned (Section 10). Until the
assignment, implementations use 32768 from the private use range.

**Base context.** The base context is the context of [RFC9528]
Appendix A.1 without ID Context. The Sender ID of the device is `C_R`,
the Sender ID of the server is `C_I`. It protects only the combined
request and its response.

**Derived contexts.** OSCORE requests show `kid` and Partial IV in clear
text. With one context per device, `kid` is constant and the Partial IV
counts. Every gateway can then link all messages of a device. Courier
therefore uses one OSCORE context per request. This scheme is new.

```
dir          = 0x01 for an uplink request, 0x02 for a downlink request
i            = index, a 32-bit counter per direction, starting at 0
ID Context   = dir || uint32(i)                              (5 bytes)
kid(dir, i)  = HMAC-SHA-256(K_kid, dir || uint32(i))[0..6]   (7 bytes)

Sender ID of the requester  = kid(dir, i)
Sender ID of the responder  = empty byte string
```

An endpoint derives the context per [RFC8613] Section 3.2 from Master
Secret, Master Salt, the ID Context and the two Sender IDs. The request
uses Partial IV 0. The response uses the nonce of the request and
carries no Partial IV. A derived context protects exactly one request
and one response. An endpoint MUST NOT protect a second message of
either kind with it. No endpoint sends the ID Context.

The OSCORE option of a request is 9 bytes: flag byte 0x09, Partial IV
0x00, and the 7-byte `kid`. Each `kid` appears once and looks random to
a party without `K_kid`. A receiver finds the index from the `kid` by
comparison with the `kid` values of the indexes it accepts. Two contexts
can have the same `kid`. A server MUST then try each of them.

**Uplink indexes.** The device assigns the index when it protects the
request, directly before the first offer. Let H be the highest index the
device assigned and U the highest index with a verified response. Let T
be the highest index that the server processed. H, U and T are -1 in a
new context set. The first index is 0.

- The device MUST store a reserved index in non-volatile memory before
  it uses an index above the stored value. It SHOULD reserve 16 indexes
  per write. After a reboot it continues above the stored value.
- The device MUST NOT assign an index above U + 64. It uses the indexes
  above U + 56 only for handshake and control messages. An application
  uplink that gets no index waits unprotected in the device. Section 3.3
  states how the device gets a free index.
- An uplink whose index is H - 64 or lower becomes EXPIRED.
- The server MUST accept an index i that it did not process only if T -
  64 < i <= T + 64.

**Downlink indexes.** Let A be the highest index for which the server
verified a response, and `top` the highest index that the device
processed. A and `top` are -1 in a new context set. The first index is
0.

- The server MUST store an index in non-volatile memory before it
  releases the request.
- The server MUST NOT assign an index j while a request with an index of
  j - 4 or lower is not complete and not abandoned.
- The server MUST NOT assign an index above A + 32. It uses the index
  A + 32 only for a control request with `rekey`.
- The device MUST execute a request with an index i that it did not
  process only if top < i <= top + 32.
- If top - 4 < i < top, the device MUST answer a request with an index i
  that it did not process with 4.09. It MUST NOT execute this request
  (Section 5.5).
- The device MUST discard a request with any other index.
- The device MUST store `top` and the processed indexes above top - 4 in
  non-volatile memory before it processes a request.

**Loss of state.** An endpoint that cannot guarantee the rules above,
for example a server restored from a backup, MUST delete its contexts.
The device then recovers as Section 8.5 defines. Reuse of an index with
different content breaks the confidentiality and integrity of both
messages.

A device stores about 80 bytes per context set: Master Secret, Master
Salt, `K_eid`, `K_kid` and the counters. Each key protects two messages,
so the limits for AEAD use are not reached. An endpoint MUST NOT delete
a context because a verification failed.

This section has open issues (Appendix D, D-2, D-11, D-14 and D-26).

### 8.5. Key Update and Recovery

A key update is a new handshake while a context is active. It gives new
keys that do not depend on the old ones. A binding holds up to three
context sets: CUR (active), NEXT (handshake in progress) and PREV
(replaced).

The device starts a key update:

- 30 days after CUR became active (RECOMMENDED),
- when the server sends `rekey` (Section 5.6),
- before an index reaches 2^32 - 1 (Section 8.4).

The device does not start a key update while it holds PREV.

In a key update, `message_1` and `message_2` are the payloads of an
ordinary protected exchange under CUR. The device sends `POST
/.well-known/edhoc` with `true || message_1` as an uplink. The server
returns `message_2` in the response. The combined request follows as in
Section 8.2. CUR does not protect the combined request. The server knows
the device before it creates the session, and gateways see no `EID_hs`.

| Step | Device | Server |
|------|--------|--------|
| Combined request sent and verified | Uses CUR | Stores NEXT, under the order rule of Section 8.3. Still protects downlinks with CUR. |
| Response to the combined request verified | NEXT becomes CUR, the old CUR becomes PREV. Queues a control request under the new CUR. Uses the `K_eid` of the new CUR. | |
| First indexed uplink of the new context set verified | | NEXT becomes CUR, the old CUR becomes PREV. Protects downlinks with the new CUR. |
| 96 h later | Deletes PREV | Deletes PREV |

Both sides accept requests under CUR and PREV. The server also accepts
uplinks under NEXT. A message lost at any step leaves at least one
context set that both sides hold. The server resolves EIDs under NEXT,
CUR and PREV, because the device uses the new `K_eid` before the server
knows that NEXT is active. If a set becomes PREV while an older PREV
exists, the endpoint deletes the older PREV.

**Recovery.** The static keys are the root of recovery. A device that
holds a context the server lost starts an unprotected handshake
(Section 8.3) and keeps CUR. The conditions are:

- 7 days passed in which at least 20 uplinks got an ACK from a gateway
  and the device verified no response, or
- the device received an unprotected 4.01 response to an uplink and
  verified no response on this binding for the time `T_401`.

The maker of the device sets `T_401`. The value MUST be at least 1 h and
at most 24 h. The default is 24 h. A shorter time restores the
connection to a server that lost its contexts earlier. It also gives a
gateway with a forged 4.01 response an earlier start of a handshake (see
below).

`T_401` SHOULD NOT be below the time in which the device expects a
verified response, for example its reporting interval. A device that
sends less often than `T_401` has no verified response in this time also
in normal operation. The first gateway that takes an uplink can then
start a recovery with a forged 4.01.

A device does not know how long it was off, and its time of operation can
continue up to 4 h ahead of the real time after a restart. For the
second condition the device therefore MUST count `T_401` from the last
verified response or from its last restart, whichever is later. A device
that restarts more often than `T_401` would then never recover. So the
second condition is also true when the device estimates that the last
verified response is 24 h or more ago. This estimate SHOULD include the
time ahead of the restarts. In both cases the recovery starts only with
an unprotected 4.01 response, and not with the end of the time.

[RFC8613] Section 8.2 lets a server send the 4.01 response when it finds
no context. A server MUST NOT send an unprotected 4.01 response for an
unknown context if it is not sure that its state is the present one. An
example is a second instance of the server that loaded its state before
another instance changed it. Such an instance checks its state first, or
it sends no 4.01 response. Without this rule a device can end an uplink
that the server processed.

The device starts at most one recovery handshake per 24 h.

During the recovery the binding has two entries (Section 4.1). The entry
with `EID(n)` carries all messages under CUR, so downlinks of a server
that still holds the context reach the device. The entry with `EID_hs`
carries the handshake messages. When the device verifies the response to
the combined request, the new context set becomes CUR and the old CUR
becomes PREV.

**Uplinks under a lost context.** After a recovery the queue of the
device can hold uplinks that the old context protects. A server that
lost this context can never read them. The device MUST change such an
uplink to EXPIRED when it receives an unprotected 4.01 response to this
uplink and all of these conditions are true:

- The uplink is protected under PREV.
- CUR replaced PREV in a recovery, not in a key update.
- The device verified a message of the server under CUR. The response to
  the combined request is such a message.

The device MUST keep the information about the second condition over a
restart. A verified response under PREV completes its own uplink and has
no effect on the others: a gateway can deliver it after the server lost
the context.

The rule applies to uplinks of every kind. The application learns the
end of its uplinks. The device creates a control request under CUR when
Section 5.6 asks for one, and it sends a firmware status that got no
response again under CUR.

In every other case a 4.01 response MUST NOT change the state of an
uplink. The device MUST NOT protect the content of the expired uplink
again by itself, because the server can have processed the uplink before
it lost the context. The application decides if it sends the content
again. A message that the application sends again MUST contain a value
by which the server application finds duplicates, if a second processing
does harm.

A gateway that is the only contact of a device for `T_401` can cause a
recovery with a forged 4.01. The device then shows a constant `EID_hs`
next to its rotating EID until the handshake ends, for at most 72 h
(Section 8.9). The attacker gains no key, because the device keeps CUR
and the handshake authenticates the server.

The protocol does not use KUDOS or EDHOC_KeyUpdate ([RATIONALE]).

This section has open issues (Appendix D, D-4, D-5, D-12 and D-31).

### 8.6. Change of Server

The server of a binding can move the device to another server, or
replace its own key, with a home record (Section 5.6).

1. The owner gives `CRED_I` to the operator of the new server.
2. The old server sends a control request with a `home-record` that has
   a higher version.
3. If the name in the record equals the name of the binding, the device
   replaces the pinned `CRED_R` list and starts a key update. A record
   with two `CRED_R` values lets the server change its key without a
   fixed switch time.
4. If the name differs, the device creates a second binding from the
   record and runs an unprotected handshake with the new server. It
   keeps the old binding.
5. When the new context is active, the device sends a control request
   with `release` to the old server. It deletes the old binding when it
   verifies the response, or 14 days after step 4.
6. If the new context is not active 14 days after step 4, the device
   deletes the new binding and keeps the old one.

The device MUST ignore a home record whose version is not higher than
the stored version of this binding. The `ctl-up` of the response carries
the version that the device holds, so the server sees if the device
adopted the record.

Special cases:

- If the device has no free binding for step 4, it does not adopt the
  record.
- If a record with a higher version arrives while a change is in
  progress, the device deletes the binding that it created in step 4. It
  starts again with the new record. The 14 days start again.
- If the name of the record is the name of another binding of the
  device, the device adopts the record and continues with step 5.
- The server that answers a `release` deletes the context sets of the
  device. It keeps the stored response for the time of Section 5.4.
- If the server receives a `release` under CUR while it holds NEXT, it
  MUST delete CUR and PREV, and it MUST keep NEXT. The device can have
  bound itself to the same server again, for example under a second name
  of the server, and it has not used the new context set yet. NEXT can
  also come from a key update that the device did not complete. The
  server therefore MUST delete a NEXT that stays without CUR for 96 h
  after the `release`.
- A `release` under PREV MUST NOT delete a context set. It belongs to an
  earlier change. PREV ends as in Section 8.5.
- The open downlink requests under a deleted context set end. The server
  reports this to its application, which decides if it sends them again
  under the new context set.

The old server holds only the public key of the device. After the change
it cannot impersonate the device and cannot read its traffic.

A home record with two `CRED_R` values also permits a reserve key: the
operator keeps the private key of the second value offline.

- The two values have equal rights. The device accepts a handshake with
  each of them. The record has no order and no time limit for them.
- After the loss of the first key, the server uses the reserve key. The
  device accepts it in the next handshake.
- After a theft of the first key, the reserve key does not remove the
  stolen key. The removal is a home record with a higher version that
  does not contain the stolen credential. It protects only a device that
  receives this record before the attacker completes a handshake with
  the device. The attacker can otherwise send its own home record. With
  the version 2^64 - 1 the device accepts no later record.
- A stolen reserve key gives the attacker the same power. The operator
  MUST keep the private key of the reserve offline until it uses it.
- A device that has a binding gets a reserve only through a home record
  of its server.

This section has open issues (Appendix D, D-6 and D-33).

### 8.7. Local Claim

The local claim lets the owner set a new server when the old server no
longer exists. It needs physical access to the device and the claim
code.

The manufacturer sets the claim permission of a device (Section 8.1). No
server and no message can change it. The owner cannot recover a product
without the permission when its server disappears. The manufacturer of
such a product MUST state this to the owner.

1. A physical action on the device, defined by the product, opens the
   claim window for 120 s. The RECOMMENDED action is a button press of
   10 s. The device sets the `CLAIM` flag in the advertisement and key 4
   in `info`. The connection budget of Section 4.6 does not apply in the
   window, and the device sets the budget to 12 tokens when the window
   opens.
2. The tool of the owner connects as a gateway. It also acts as the
   EDHOC Responder. All messages of the claim use the entry value 255.
   In the window the device sends `info` and the messages of the claim.
   It offers no uplinks and accepts no other downlinks.
3. The device runs the handshake of Section 8.2. In the claim window it
   accepts any `CRED_R`. The tool sends `ID_CRED_R` with the credential
   by value (COSE header parameter `kccs`), and the device sends
   `ID_CRED_I` with `CRED_I` by value.
4. The tool compares SHA-256(`CRED_I`) with the value that the owner
   holds. On a mismatch the tool MUST stop.
5. The tool answers the combined request with a `ctl-down` that contains
   the claim code and a home record.
6. The device compares SHA-256 of the code with the stored hash. If they
   are equal and the device has the claim permission, the device deletes
   all bindings and their contexts. It then creates one binding from the
   record. In every other case the device MUST NOT delete or create a
   binding.
7. The device sends a control request under the context of the claim,
   with key 5 of `ctl-up`. The value is 0 for a successful claim, 1 for
   a wrong code and 2 for a missing claim permission. The tool answers
   with an empty `ctl-down`.
8. The device closes the window after a successful claim, after 3
   handshakes of step 3, and after 120 s. It deletes the context of the
   claim. After a successful claim it runs a first handshake with the
   new server through any gateway.

The tool sends the code only to a device that proved the possession of
the private key for `CRED_I`. Nobody can claim a device without the
code. A wrong code does not close the window, because the code has 128
bits and an attacker cannot guess it. The code does not change. A person
who saw the code and has physical access can claim the device again.

Any BLE node that connects in the window can run step 3. It receives
`CRED_I` and can use up the 3 handshakes. The owner then opens the
window again.

This section has open issues (Appendix D, D-15).

### 8.8. Security Considerations

This section lists the attacks that the design considers and the result
of each attack. The attackers are those of the trust model
(Section 2.2). The mechanisms of Sections 5.4, 8.3 and 8.4 are new and
had no external cryptographic review (Section 2.3).

**Attacker that operates gateways:**

| Attack | Result |
|--------|--------|
| Read or change payloads | Prevented by OSCORE. |
| Forge a message of a device or a server | Prevented by OSCORE and EDHOC. |
| Forge the completion of a request | Prevented. Only a verified OSCORE response completes a request (Sections 5.2, 5.3). |
| Send ACK for an uplink and drop it | Possible. The device offers the uplink again after the re-offer timer, at the latest after 1 h, and in every other session (Section 4.5). A gateway that stays near the device and takes every offer can suppress its uplinks. |
| Replay a message | The receiver returns the stored response (Section 5.4). |
| Change the token or an outer option of a copy | The receiver processes the copy like the genuine message, and the requester discards its response. The genuine copy still gets the stored response (Section 5.4). |
| Change `message_3` or the ciphertext of a combined request | The server discards the copy and keeps the session (Section 8.3). |
| Deliver an old combined request late | It cannot replace a newer context set (Section 8.3). |
| Drop messages | Possible. The requester offers the message again through other gateways. |
| Delay a downlink request | Possible until the device processed a request with a higher index. Echo bounds the delay where the application requires it (Section 5.5). |
| Deliver downlink requests in another order | The device executes them in index order and rejects the others with 4.09 (Section 5.5). |
| Report sightings or locations that are false | Possible for EIDs that the attacker heard. Not possible for other EIDs, because EIDs cannot be predicted (Section 6.6). Relay of an advertisement in real time is possible. |
| Move the EID window of the server with old EIDs or false ages | Prevented. Evidence only raises the window, and `age` is not used (Section 3.3). |
| Receive downlinks for a device that is not near | Possible only with a relayed or recently heard EID. The copies are OSCORE-protected and the server keeps distributing. |
| Name EIDs in a wait request and drop the downlink request (Section 6.8) | Delays the delivery by 5 s at most if another gateway near the device waits. Without another waiting gateway the request waits for the next sync, as without the resource. The number of hostile wait requests does not change the 5 s. |
| Learn by a wait request when the server sends a request to a device | Possible only for an EID that the attacker received. A sync gives the same downlink request, but only when the attacker asks. With wait the attacker learns the time of the request to less than one second. |
| Use up the open wait requests of a server | Possible for an attacker with many addresses. The gateways then get 503, and downlink requests arrive with the next sync as without the resource. |
| Use up the copies for offline gateways | Limited to 2 of 8 copies per source prefix. An attacker with four prefixes can take all copies of a message for 6 h. The online path is not affected (Section 6.6). |
| Evict pending handshake sessions in the server | Possible for an attacker with many addresses or in the same address prefix. The device can start again after 24 h and 3 offers of the combined request (Section 8.3). |
| Start a recovery with a forged 4.01 | Possible only if the device verified no response for `T_401` (1 h to 24 h), and at most once per 24 h. The device then shows `EID_hs` for at most 72 h (Section 8.5). The limit of one recovery per 24 h does not depend on `T_401`. A device that a person carries SHOULD use 24 h. |
| End uplinks with a forged 4.01 | Possible only after a recovery, for the uplinks that wait under PREV, as long as PREV exists. The attacker must be the only contact of the device for `T_401`. It answers the uplinks with a forged 4.01, relays the recovery handshake to the genuine server, and answers the uplinks under PREV with a forged 4.01 again. It can repeat this once per 24 h, because at most one recovery starts in this time. The loss is final for the message: it ends some hours after `T_401`, and not at the end of its lifetime of up to 72 h. A gateway that only drops messages delays them until an honest gateway comes. In a simulation of 48 h with this attacker and a `T_401` of 1 h, 3 recoveries ended 19 of 20 uplinks. Beside an honest gateway the attack does not start. The application learns that an uplink expired, and it decides if it sends the content again (Section 8.5). A key update does not open this attack. |
| Link the messages of a device | Limited (Section 8.9). |
| Use the gateway of another party to send traffic to a host that does not run Courier | Prevented by the consent check (Section 6.1). |
| Use the gateway of another party to load a Courier server | Limited. A BLE node can cause sync requests with invalid uplinks and blob fetches towards a server that passed the check. The limits per session and per server name bound the volume (Sections 6.7, 7.5). The server can then throttle the address of an honest gateway. |
| Fill the cache of another gateway | Limited by the shares per server name and per EID (Section 6.7). |

**Attacker with BLE access to the device:**

| Attack | Result |
|--------|--------|
| Track the device by its advertisement | Limited to one rotation period of 900 s for a party without further data. Section 8.9 lists the cases with a longer time: tags, `EID_hs`, repeated uplinks and recorded downlinks. |
| Connect again and again to drain the battery | Limited by the connection budget (Section 4.6). After the budget is used, the attacker can still take each new token. The device is then connectable for one session per 5 minutes. This limits the energy, not the loss of availability. |
| Hold a connection open | Limited to 30 s per session, or 120 s with valid blob units (Section 4.4). |
| Send forged responses, errors or `message_2` | Ignored or discarded (Sections 5.1, 8.3). Each forged `message_2` costs the device two Diffie-Hellman operations. The limit is 2 per session. |
| Send blob units that are false | Detected by hash. The limit is 2 per session (Section 7.4). |
| Copy an advertisement to attract downlinks | The copy receives protected bytes. The gateway keeps the downlink until its TTL and the server keeps distributing until the response is verified. The copy can fill the uplink limit of this EID in the gateway until the EID changes (Sections 6.4, 6.7). |
| Present many server names to a gateway | Limited, not prevented. The node can use up the limits for new names and for unknown hints of the gateways near it. These gateways then learn no other new server for up to 1 h (Sections 4.6, 6.1). |
| Claim the device | Needs the physical action and the claim code (Section 8.7). |
| Block a local claim | Possible while the attacker is near the device in the claim window. It can use up the 3 handshakes of the window (Section 8.7). |

**Attacker that operates a server:**

| Attack | Result |
|--------|--------|
| Receive data of devices of other servers | Prevented. Gateways separate state by server name (Section 6.2). The messages are protected in any case. |
| Queue downlinks for devices of other servers | Prevented. A gateway delivers a downlink only through an entry that names the sending server (Section 6.4). |
| Choose a name whose hint equals that of another server | Possible with about 2^32 hash operations. The attacker receives sightings without location for the EIDs of the other server (Section 6.2). It cannot resolve them. |
| Make a gateway connect to devices again and again with the `wake` flag | Possible only for a device that lists the name of the attacker, or whose hint equals that of the attacker. Wait removes the delay until the next sync. The limits are the connection budget of the device and the limit of 3 deliveries per downlink and EID. A downlink with a new `msg-id` ends the hold-down (Sections 4.6, 6.4). |
| Use gateways as storage | Limited by the cache shares (Sections 6.7, 7.5). |
| Remove the claim permission of a device | Prevented. The manufacturer sets the permission (Section 8.7). |

**Compromise of keys:** A leaked context set exposes the traffic of that
set until the next key update. A leaked static key of a device lets the
attacker impersonate that device. A leaked static key of a server lets
the attacker impersonate the server towards all its devices. This state
lasts until each device received a home record with a new `CRED_R`. This
document defines no offline recovery key for that case. Traffic recorded
today is exposed to a future attacker with a quantum computer, because
P-256 is not quantum-resistant.

### 8.9. Privacy Considerations

A party that does not share a context with the device sees the
following:

- The hint. It names the server. A server with few devices gives them a
  small anonymity set, whatever the EID does.
- The EID, which changes every 900 s together with the BLE address.
- `EID_hs`, which stays constant during an unprotected handshake, at
  most 72 h. All entries of a device use one BLE address. A constant
  `EID_hs` therefore also links the rotating EIDs of the other entries
  for this time. This applies to a recovery (Section 8.5) and to a
  change of server (Section 8.6). A device MAY use a separate BLE
  address per entry if its controller allows that.
- Sizes and times of messages. This document defines no padding.
- The fact that a handshake occurs.
- Messages of one session belong to one device.
- An uplink that the device offers again has the same bytes. Two
  gateways that receive it can link the two EIDs of these sessions. The
  link ends with the lifetime of the uplink.
- A gateway that holds tags recognizes the device during the covered
  time, at most 24 h per copy (Section 6.6). A party gets such a copy if
  it heard the device, a downlink is pending, and the server allows the
  offline path for the device. A party that hears the device again in
  the covered time can ask for a further copy. The limits of Section 6.6
  bound the number of copies. They do not end this chain while downlinks
  are pending.
- A party that recorded a downlink request can send it to a device
  later. Only the target answers. The test works for 96 h after the
  device processed the request (Section 5.4). A request that the device
  did not process has a longer time. For it, the test works until the
  index leaves the window or the device deletes the context set
  (Section 8.4).
- A tag of a 6-byte EID (Profile L) allows a preimage search with about
  2^48 hash operations. Profile L is therefore not for products
  (Section 4.1).
- In the claim window, any BLE node that connects receives `CRED_I`
  (Section 8.7).
- A `blob-id` shows the product and the version. The requested units can
  distinguish devices. Rule 8 of Section 7.4 reduces this and does not
  remove it.

A wait request tells the server more often which devices are near one
source address: a new request follows each change of the EIDs, where a
sync reports an EID once per sighting interval. The request contains no
location and no RSSI. The open connection also shows the server how long the
gateway is online. A gateway on a personal device SHOULD send wait
requests only if its operator permits it.

A gateway sees the names of the servers it serves. A network observer
sees these names in DNS and in SNI.

Sightings with location reveal where a device was, and also where the
operator of a gateway was. A gateway on a personal device gives an exact
location only to servers that its operator selected by name
(Section 6.3). A device can name any server, so the name alone is no
reason to trust it. A server MUST limit the retention of sightings. A
server SHOULD NOT store locations that the application does not need.
Section 6.3 gives the rules for gateways. Section C.7 gives the rules
for distances and positions.

This section has open issues (Appendix D, D-31).


## 9. Parameters

All values are defaults of version 1. They are derived from assumed
storage times, not from measurements.

| Parameter | Value | Section |
|-----------|-------|---------|
| EID rotation period | 900 s, tolerance 2 % | 3.3 |
| EID window of the server | n_low - 96 to n_high, at most 4096 values | 3.3 |
| Control request without other traffic | after a reboot, and after 24 h (at most 7 days) | 3.3 |
| Entries in `info` | at most 8 | 4.2 |
| Largest message | 1152 bytes (device: at least 512) | 5.1 |
| Messages without ACK or NACK per direction | 8 | 4.3 |
| Session: notifications enabled within | 3 s | 4.4 |
| Session: inactivity limit | 5 s | 4.4 |
| Session: WAIT | at most 10 s, at most 2 per session | 4.4 |
| Session: duration | 30 s, with blob transfer 120 s | 4.4 |
| HANDED-OFF uplinks offered again per session | 8, each at most once per 60 s | 4.4 |
| Re-offer timer | min(60 s x 4^(k-1), 1 h) x (0.75 to 1.25) | 4.5 |
| Uplink lifetime in the device | 72 h | 4.5 |
| Connection budget | 12 tokens, 1 token per 5 min, 6 reserved for the READY state | 4.6 |
| Hold-down per gateway and EID | 60 s | 4.6 |
| Connections for unknown hints | 10 hints per hour, 3 per hint and hour | 4.6 |
| Response cache of the server | 96 h | 5.4 |
| Response cache of the device | 4 responses, each for 96 h | 5.4 |
| Downlink requests not complete | 4 per binding | 5.3 |
| `ECHO_LIFETIME` | 24 h, or 30 s for actions | 5.5 |
| Consent validity | 24 h, at most 7 days | 6.1 |
| Consent failure cache | 5 min, doubling to 24 h | 6.1 |
| Checks for new names per gateway | 10 failed and 30 in total per hour, 2 per registrable domain | 6.1 |
| Names per hint in a gateway | 4 | 6.1 |
| Sighting interval per EID and server | 900 s | 6.4 |
| Sync again after status 2 | after 2 s, at most twice per session | 6.4 |
| Deliveries of one downlink | once per session, 3 per EID | 6.4 |
| Sync body accepted by the server | at least 65536 bytes | 6.3 |
| Downlink budget of a sync | 16384 bytes | 6.3 |
| Carry time | at most 24 h | 6.3 |
| Location: time between position and reception of the EID | at most 30 s | 6.3 |
| Uplink TTL in the gateway | 24 h | 6.7 |
| Uplinks per EID and per session in the gateway | 8 and 16 | 6.7 |
| Downlink TTL | at most 24 h | 6.4 |
| Tags per downlink | at most 98 (24 h) | 6.6 |
| Copies for offline gateways | 8 per message in 6 h, 2 per source prefix | 6.6 |
| Wait: duration of an open request | 50 s | 6.8 |
| Wait: open requests per gateway and server name | 1 | 6.8 |
| Wait: age of an EID in the request, and of an advertisement for a connection at once | at most 60 s | 4.6, 6.8 |
| Wait: EIDs per request, `msg-id` values per EID | 1000, 16 | 6.8 |
| Wait: time between the starts of two requests | at least 2 s | 6.8 |
| Wait: time until the other gateways get the downlink request | 5 s | 6.8 |
| Wait: time after a failure | 10 s, doubling to 1 h, x (0.5 to 1.5) | 6.8 |
| Blob size, block size | 1 MiB, 4096 bytes | 7.1 |
| Blob sessions | 4 per hour | 7.4 |
| Blob fetch per server name in a gateway | 4 MiB per hour, 4 failed requests per hour | 7.5 |
| Handshake session in the device | 72 h, replacement after 24 h and 3 offers of the combined request | 8.3 |
| Pending session in the server | 96 h | 8.3 |
| Pending sessions per source prefix | 1000 | 8.3 |
| Failed combined requests per session | 16 per source prefix and hour, 2^20 in total | 8.3 |
| Uplink index window and lookahead | 64 and 64, the last 8 for handshake and control | 8.4 |
| Downlink index window and lookahead | 4 and 32 | 8.4 |
| Key update interval | 30 days | 8.5 |
| PREV retention | 96 h | 8.5 |
| Recovery handshake | after 7 days and 20 uplinks, or after a 4.01 and `T_401` without a verified response; at most 1 per 24 h | 8.5 |
| `T_401` | 1 h to 24 h, default 24 h, set by the maker of the device | 8.5 |
| Change of server | 14 days | 8.6 |
| Claim window | 120 s, 3 handshakes | 8.7 |

This section has open issues (Appendix D, D-29).


## 10. IANA and Bluetooth SIG Considerations

This document invents no registered value. The following assignments are
open.

| Item | Registry | Status |
|------|----------|--------|
| 16-bit service UUID for Profile S | Bluetooth SIG, member UUID | TBD. Needs a SIG member that owns the UUID. |
| 128-bit service UUID `c616955a-b6d2-418a-b730-52c9e8818982` | none | In use for Profile L. No registration needed. |
| 128-bit characteristic UUID `6618bec3-cc2b-4b70-a36a-a9809677fdec` | none | In use. No registration needed. |
| Well-known URI suffix `courier` | Well-Known URIs [RFC8615] | TBD. Used for `https` and `coap` in this document. |
| EDHOC exporter label TBD1 | EDHOC Exporter Labels [RFC9528] | TBD. 32768 (private use) until assigned. |

This document defines no CoAP option and no CoAP Content-Format. It asks
IANA and the Bluetooth SIG for no action at this time.


## 11. References

### 11.1. Normative References

- **[RFC1034]** Mockapetris, P., "Domain names - concepts and
  facilities", STD 13, RFC 1034, November 1987.
- **[RFC1035]** Mockapetris, P., "Domain names - implementation and
  specification", STD 13, RFC 1035, November 1987.
- **[RFC2104]** Krawczyk, H., Bellare, M., and R. Canetti, "HMAC:
  Keyed-Hashing for Message Authentication", RFC 2104, February 1997.
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate
  Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC5869]** Krawczyk, H. and P. Eronen, "HMAC-based
  Extract-and-Expand Key Derivation Function (HKDF)", RFC 5869, May
  2010.
- **[RFC5890]** Klensin, J., "Internationalized Domain Names for
  Applications (IDNA): Definitions and Document Framework", RFC 5890,
  August 2010.
- **[RFC6234]** Eastlake 3rd, D. and T. Hansen, "US Secure Hash
  Algorithms (SHA and SHA-based HMAC and HKDF)", RFC 6234, May 2011.
- **[RFC6890]** Cotton, M., Vegoda, L., Bonica, R., Ed., and B.
  Haberman, "Special-Purpose IP Address Registries", BCP 153, RFC 6890,
  April 2013.
- **[RFC7252]** Shelby, Z., Hartke, K., and C. Bormann, "The Constrained
  Application Protocol (CoAP)", RFC 7252, June 2014.
- **[RFC7959]** Bormann, C. and Z. Shelby, "Block-Wise Transfers in the
  Constrained Application Protocol (CoAP)", RFC 7959, August 2016.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC
  2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC8323]** Bormann, C., et al., "CoAP (Constrained Application
  Protocol) over TCP, TLS, and WebSockets", RFC 8323, February 2018.
  Only the message format of Section 4.2 is used.
- **[RFC8392]** Jones, M., Wahlstroem, E., Erdtman, S., and H.
  Tschofenig, "CBOR Web Token (CWT)", RFC 8392, May 2018.
- **[RFC8610]** Birkholz, H., Vigano, C., and C. Bormann, "Concise Data
  Definition Language (CDDL): A Notational Convention to Express Concise
  Binary Object Representation (CBOR) and JSON Data Structures", RFC
  8610, June 2019.
- **[RFC8613]** Selander, G., Mattsson, J., Palombini, F., and L. Seitz,
  "Object Security for Constrained RESTful Environments (OSCORE)", RFC
  8613, July 2019.
- **[RFC8615]** Nottingham, M., "Well-Known Uniform Resource Identifiers
  (URIs)", RFC 8615, May 2019.
- **[RFC8949]** Bormann, C. and P. Hoffman, "Concise Binary Object
  Representation (CBOR)", STD 94, RFC 8949, December 2020.
- **[RFC9052]** Schaad, J., "CBOR Object Signing and Encryption (COSE):
  Structures and Process", STD 96, RFC 9052, August 2022.
- **[RFC9053]** Schaad, J., "CBOR Object Signing and Encryption (COSE):
  Initial Algorithms", RFC 9053, August 2022.
- **[RFC9110]** Fielding, R., Nottingham, M., and J. Reschke, "HTTP
  Semantics", STD 97, RFC 9110, June 2022.
- **[RFC9112]** Fielding, R., Ed., Nottingham, M., Ed., and J. Reschke,
  Ed., "HTTP/1.1", STD 99, RFC 9112, June 2022.
- **[RFC9113]** Thomson, M., Ed. and C. Benfield, Ed., "HTTP/2", RFC
  9113, June 2022.
- **[RFC9175]** Amsüss, C., Preuß Mattsson, J., and G. Selander,
  "Constrained Application Protocol (CoAP): Echo, Request-Tag, and Token
  Processing", RFC 9175, February 2022.
- **[RFC9525]** Saint-Andre, P. and R. Salz, "Service Identity in TLS",
  RFC 9525, November 2023.
- **[RFC9528]** Selander, G., Preuß Mattsson, J., and F. Palombini,
  "Ephemeral Diffie-Hellman Over COSE (EDHOC)", RFC 9528, March 2024.
- **[RFC9668]** Palombini, F., et al., "Using Ephemeral Diffie-Hellman
  Over COSE (EDHOC) with the Constrained Application Protocol (CoAP) and
  Object Security for Constrained RESTful Environments (OSCORE)", RFC
  9668, November 2024.
- **[RFC9846]** Rescorla, E., "The Transport Layer Security (TLS)
  Protocol Version 1.3", RFC 9846, July 2026. Obsoletes RFC 8446.
- **[BT-CORE]** Bluetooth SIG, "Bluetooth Core Specification
  Version 5.4", 31 January 2023. Courier uses only functions that exist
  since version 4.2.
- **[BT-CORE-6]** Bluetooth SIG, "Bluetooth Core Specification",
  Version 6.0 or later. Only Appendix C uses it, for Channel Sounding.
- **[BT-RAS]** Bluetooth SIG, "Ranging Service", Version 1.0. Used in
  Appendix C.
- **[BT-RAP]** Bluetooth SIG, "Ranging Profile", Version 1.0. Used in
  Appendix C.

### 11.2. Informative References

- **[RFC7641]** Hartke, K., "Observing Resources in the Constrained
  Application Protocol (CoAP)", RFC 7641, September 2015.
- **[RFC9019]** Moran, B., et al., "A Firmware Update Architecture for
  Internet of Things", RFC 9019, May 2021.
- **[RFC9124]** Moran, B., Tschofenig, H., and H. Birkholz, "A Manifest
  Information Model for Firmware Updates in Internet of Things (IoT)
  Devices", RFC 9124, January 2022.
- **[RFC9171]** Burleigh, S., Fall, K., and E. Birrane, "Bundle Protocol
  Version 7", RFC 9171, February 2022.
- **[RFC9459]** Housley, R. and H. Tschofenig, "CBOR Object Signing and
  Encryption (COSE): AES-CTR and AES-CBC", RFC 9459, September 2023.
- **[SUIT-MANIFEST]** Moran, B., et al., "A Concise Binary Object
  Representation (CBOR)-based Serialization Format for the Software
  Updates for Internet of Things (SUIT) Manifest",
  draft-ietf-suit-manifest-38. In the RFC Editor queue, not published as
  an RFC on 2026-12-23.
- **[RFC9864]** Jones, M.B. and O. Steele, "Fully-Specified Algorithms
  for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing
  and Encryption (COSE)", RFC 9864, October 2025.
- **[SUIT-MTI]** Moran, B., et al., "Cryptographic Algorithms for
  Internet of Things (IoT) Devices", draft-ietf-suit-mti-23. In the RFC
  Editor queue, not published as an RFC on 2026-12-23.
- **[SUIT-ENC]** Tschofenig, H., et al., "Encrypted Payloads in SUIT
  Manifests", draft-ietf-suit-firmware-encryption-26.
- **[OMLOX]** PROFIBUS & PROFINET International, "omlox hub:
  Specification, API and Behavior".
- **[RATIONALE]** "Courier Protocol: Rationale", file
  `docs/rationale.md` in the repository of this document. It is not
  normative.


## Appendix A. Firmware Update Profile

This profile shows how Courier carries firmware updates with SUIT. It is
not part of the core protocol. The support of this profile is OPTIONAL.
The architecture and the information model are those of [RFC9019] and
[RFC9124]. The profile depends on [SUIT-MANIFEST] and [SUIT-MTI], which
are not published as RFCs. The profile is not stable before these two
documents are published as RFCs.

Roles: the author signs the manifest. The server distributes it. OSCORE
authenticates only the server. A server therefore cannot install
firmware that the author did not sign, and an author cannot read device
traffic.

```
Author  -- signed manifest, encrypted image, CEK -->  Server
Server  -- OSCORE: fw-offer (manifest, CEK) ------->  Device
                                                      (downlink)
Gateway <-- blob ----------------------------------   Server
                                                      (Section 7.2)
Gateway -- blob units ----------------------------->  Device
                                                      (Section 7.3)
Device  -- OSCORE: fw-status ---------------------->  Server
                                                      (uplink)

              Figure 16: Path of a Firmware Update
```

**Manifest.** One component and one signature (COSE_Sign1). The digest
is SHA-256 and the signature algorithm is ESP256 [RFC9864], as in the
profile `suit-sha256-esp256-ecdh-a128ctr` of [SUIT-MTI]. The manifest
MUST contain vendor ID and class ID conditions.
`suit-parameter-image-digest` and `suit-parameter-image-size` describe
the plaintext image. `suit-parameter-fetch-arguments` carries the blob
reference:

```cddl
courier-fetch-args = {    ; wrapped in a bstr, covered by the signature
  1 => bstr .size 16,     ; blob-id (Section 7.1), computed over the ciphertext
  2 => uint,              ; blob size in bytes
  ? 3 => -65534,          ; encryption algorithm A128CTR
  ? 4 => bstr .size 16,   ; initial counter block
}
```

[RFC9459] registers A128CTR as "Deprecated", because AES-CTR alone gives
no integrity. In this profile the block hashes protect the ciphertext
and the signed image digest protects the plaintext.

**Messages.** The device offers the resource `/.well-known/courier/fw`
and the server offers the same path. Method POST, Content-Format 60.

```cddl
fw-offer = {              ; server to device
  1 => bstr,              ; SUIT_Envelope
  ? 2 => bstr .size 16,   ; content encryption key (CEK) of this blob
  ? 3 => 0 / 1,           ; 0 = install when complete (default), 1 = wait
  ? 4 => uint .ge 96,     ; server check: hours after the trial boot in which
                          ; the device must verify one response of the server
}
fw-control = {            ; server to device
  1 => 0 / 1,             ; 0 = cancel, 1 = activate
  2 => uint,              ; manifest sequence number
}
fw-status = {             ; device to server
  1 => uint,              ; manifest sequence number
  2 => 0..8,              ; state
  ? 3 => bstr .size 8,    ; first 8 bytes of the digest of the running image
  ? 4 => uint,            ; verified blocks
  ? 5 => int,             ; error code
}
```

States: 0 idle, 1 accepted, 2 loading, 3 image verified, 4 waiting for
activation, 5 trial boot, 6 confirmed, 7 rolled back, 8 rejected. The
device reports each change of state and at most one progress message per
day. An offer with a content key is about 332 bytes and fits one
message. A larger manifest uses block-wise transfer inside OSCORE.

**Rules.**

1. The device stores two sequence numbers: the number of the confirmed
   image, and the highest number of an offer that it accepted. The
   device MUST reject a manifest whose sequence number is lower than
   either of them. It accepts an equal number only for the same manifest
   digest, so that a transfer can continue. This follows the rule of
   [SUIT-MANIFEST] Section 6.1 to select the latest valid manifest.
2. The device sets the accepted number back to the confirmed number only
   in two cases. In the first case, the accepted update fails its local
   test (rule 3). In the second case, the server cancels the update with
   `fw-control`.
3. A new image confirms itself with a local test after the trial boot.
   The product defines the test. It SHOULD cover a complete boot, the
   self-test of the product and a working BLE stack. If the test fails,
   or the image does not confirm within a boot time limit of the
   product, the bootloader restores the previous image. The device
   raises the confirmed number when the image confirms.
4. The device MUST NOT roll back an image because the contact to the
   server is missing, unless the offer has key 4. With key 4 the device
   restores the previous image when it verified no response of the
   server in the stated time. The least value is 96 h, which is above
   the lifetime of an uplink.
5. After a failed local test the device does not install the same digest
   again, until the server sends it in a new offer. A rollback under
   rule 4 does not block the digest.
6. `fw-control` causes an action. The device MUST apply Echo to it
   (Section 5.5). A replayed offer gets the stored response
   (Section 5.4). Rule 1 and the index order of Section 5.5 reject a
   delayed offer.
7. The author MUST use a new random content key for each blob. The
   device verifies the hash of each encrypted block before it decrypts.
8. The device holds at least two key slots for authors. These keys are
   separate from the EDHOC credentials. The device MUST NOT change them
   in a change of server (Sections 8.6 and 8.7). A new author key needs
   a manifest signed with an existing author key.
9. The profile permits an unencrypted image. Every gateway can then read
   the image.

One content key per release, delivered to each device through OSCORE,
keeps the blob identical for all devices and lets gateways store it. The
key transport is specific to Courier. It is not the key distribution of
[SUIT-ENC]. A single extracted device reveals the image of that release.

A gateway can withhold an update. The device cannot detect that. The
server detects it from missing status messages.

The transfer time is not measured ([RATIONALE]).


## Appendix B. Byte Budgets and Test Vectors

A script computed the values in this appendix. The script builds the
encodings and validates the CBOR examples against the CDDL of this
document. It runs no protocol. The values do not come from an
implementation.

**Advertisement** (flags 0x21, name `iot.example.com`, EID(5) of the
test vector, `ffff` in place of the 16-bit UUID):

```
Profile S, 24 bytes:
  020106 0303ffff 1016ffff 21 7f263fb8 1b9c42e8442dce4d
Profile L, 31 bytes:
  020106 1b21 828981e8c95230b78a41d2b65a9516c6 21 7f263f 1b9c42e8442d
Wake advertisement, 21 bytes:
  020106 1107 828981e8c95230b78a41d2b65a9516c6
```

**GATT and gateway interface:**

| Item | Bytes |
|------|-------|
| `info`, one entry, 15-byte name | 35 |
| `info`, one entry, 100-byte name | 121 |
| `info`, four entries, 100-byte names, keys 3 and 4 | 461 |
| `info`, eight entries, 100-byte names, keys 3 and 4 | 909 |
| `consent`, 15-byte name, keys 2 and 3 | 29 |
| `consent`, 15-byte name, keys 2, 3 and 4 | 31 |
| Wait request, one EID | 16 |
| Wait request, one EID with one `msg-id` | 27 |
| Sync request, one sighting | 18 |
| Sync request, one sighting with RSSI and location | 34 |
| Sync request, one uplink of 47 bytes | 68 |
| Sync response, one result and one response downlink (15 bytes) with one tag, `wake` and key 5 | 61 |
| Sync response, one downlink of 47 bytes with 27 tags (6 h) and `wake` | 306 |
| Sync response, one downlink of 47 bytes with 98 tags (24 h) and `wake` | 947 |
| BLOB-WANT for 32 units | 24 |

**Messages** (format of Section 5.1, 2-byte token for the device, 8-byte
token for the server, 8-byte AEAD tag):

| Message | Bytes |
|---------|-------|
| EDHOC `message_1`, `message_2`, `message_3` without CoAP | 37, 49, 28 |
| `message_1` as unprotected request | 63 |
| `message_2` as unprotected response | 56 |
| Combined request with `ctl-up` (7 bytes) | 80 |
| Key update: `message_1` inside OSCORE | 83 |
| Key update: `message_2` inside OSCORE | 67 |
| Uplink request, one-character Uri-Path | 27 + payload |
| Response with payload | 16 + payload |
| Response 2.04 without payload | 15 |
| Control request with `ctl-up` (7 bytes) | 54 |
| Downlink with a home record (15-byte name, one `CRED_R`) | 178 |

The `ctl-up` of 7 bytes has keys 1 and 2. Key 4 with the value 1152 adds
4 bytes.

A home record with a 100-byte name and two `CRED_R` values that carry
100-byte subject names gives a downlink of 537 bytes. Section 5.1 limits
a control request to the message limit of the device. A server uses
short subject names in `CRED_R` to keep this limit.

**Test vectors.** The key derivation of the script reproduces the Sender
Key of [RFC8613] Appendix C.3. Input: `PRK_exporter` = `000102...1f` (32
bytes), TBD1 = 32768.

```
server-name     iot.example.com
hint            7f263fb8

Master Secret   507ccdf782f18ae0879116ca125acb5a
Master Salt     5582780dd4647f61
K_eid           fe223f6e9943e8cd9ac6b4874453bbbd
K_kid           c6261a854678b59cc02757ba841be9c7

EID(5)          1b9c42e8442dce4d
tag of EID(5)   cf0105f9e6c3e847

uplink, i = 5:
  ID Context    0100000005
  kid           f426b3116e6125
  Sender Key of the device   b8a4c9757ecac471a7042ecaee850155
  Sender Key of the server   5b6e020fbec34a4363f8e954fb407bdf
  Common IV                  26e72b2d06d2dfd2e53aec0612

message_1 = 03 02 5820 000102...1f 00
                (37 bytes, G_X = 00..1f, a value without a known
                private key)
EID_hs          0c0dc4386fcba54e
```

`req-hash` (Section 5.4) for two copies of one request with different
tokens. The payload is a placeholder, not a valid ciphertext.

```
OSCORE option   0900f426b3116e6125                      (L = 9)
payload         101112131415161718191a1b1c1d1e1f20212223 0000000000000000

copy A          02 02 aabb 99 0900f426b3116e6125 ff <payload>
  msg-id        6b029b4da0747015
copy B          02 02 1234 99 0900f426b3116e6125 ff <payload>
  msg-id        9b091a7916cf6a90

req-hash of both copies
  7089e3e912ca079809ed9d190408b689dcbd863a8aa3074f7cc219ffa5677f83
```


## Appendix C. Ranging Profile

This profile lets a server estimate where a device is. It is not part of
the core protocol. The support of this profile is OPTIONAL. A device, a
gateway or a server that does not support it ignores its map keys
(Section 2.4).

### C.1. Evidence of the Position

A gateway can report three kinds of evidence. Each one is OPTIONAL.

| Evidence | Key of the sighting | Needs a connection | States |
|----------|---------------------|--------------------|--------|
| Presence | 1, 2 | no | The device was in radio range of the gateway. |
| RSSI | 3 | no | Signal strength at the gateway. It permits a rough estimate of the distance. |
| Distance | 16 | yes | Distance that the gateway measured with Channel Sounding [BT-CORE-6]. |

A gateway without Channel Sounding reports the RSSI. A gateway with
Channel Sounding reports the RSSI and, after a ranging request, the
distance.

One distance gives a sphere around the gateway and not a position. For a
position in a plane, the server needs the distances to at least three
gateways with known positions. For a position in space, it needs the
distances to at least four such gateways. A gateway that moves can take
the place of several gateways if the device does not move.

### C.2. New Map Keys

The keys use the range for extensions (Section 2.4).

```cddl
; additional entries of sighting (Section 6.3)
sighting-ranging = (
  ? 16 => distance,
  ? 17 => position,
)
distance = [uint, uint / null]
                          ; distance and standard uncertainty in centimetres,
                          ; null if the uncertainty is unknown
position = [zone, int, int, ? int]
                          ; x, y and z of the gateway in centimetres in the
                          ; coordinate system with the name zone
zone     = tstr .size (1..36)

; additional entry of sync-response (Section 6.4)
sync-response-ranging = (
  ? 16 => [+ ranging-request],
)
ranging-request = {
  1 => [+ tag],           ; range a device with one of these tags
  2 => uint,              ; TTL in seconds, at most 900
  * ext-key => any,
}

; additional entry of info (Section 4.2)
info-ranging = (
  ? 16 => true,           ; the device accepts ranging in this session
)

; additional entry of ctl-down (Section 5.6)
ctl-down-ranging = (
  ? 16 => uint,           ; least time in seconds between two sessions in
)                         ; which the device accepts ranging, 0 = never
```

### C.3. RSSI

The gateway SHOULD send a median in key 3. It computes the median from
the RSSI of the advertisements that it received from this EID in the
last 5 s. The median reduces the effect of single reflections. The rule
of Section 6.2 stays valid: without the name from the `info` of the
device, the gateway sends no RSSI.

A gateway MUST NOT convert an RSSI to a distance and send it in key 16.
The server makes this estimate, because only the server knows the
transmit power and the antenna of the product. The device does not send
its transmit power, because a value in the advertisement would help to
distinguish products.

A common model is d = 10^((P - RSSI) / (10 x N)) metres. P is the RSSI
at a distance of 1 m, which the manufacturer measures for the product. N
is about 2 in free space and higher in buildings. Bodies, metal and the
orientation of the device change the RSSI. A server SHOULD therefore use
the estimate only to choose the nearest gateway or an area.

### C.4. Order and Consent of the Device

Ranging costs energy and an additional pairing. It therefore needs the
consent of the device and an order of the server:

1. The server switches ranging on with key 16 of `ctl-down`. The value
   has the protection of OSCORE. The default of the device is 0, never.
2. The device sets key 16 in `info` if the value is not 0 and if this
   time passed since the last session with ranging. Without this key,
   the device MUST reject a pairing and a Channel Sounding procedure.
3. The server puts a ranging request into a sync response. It MUST do
   this only for an EID that the gateway reported in the same request.
   It SHOULD send the request to several gateways that report the
   device.
4. The gateway connects under the rules of Section 4.6. It MUST NOT
   start ranging without a ranging request whose tag matches the EID of
   the entry with the `server-name` of this request. If a session with
   this device is active, the gateway uses it.
5. The gateway uses a ranging request once per EID and deletes it when
   its TTL ends.

A session that serves only for ranging does not return its token of the
connection budget (Section 4.6). The budget therefore also limits the
energy that ranging can use.

### C.5. Encryption of the Link

[BT-CORE-6] Vol 3 Part C Section 10.11 requires an encrypted link for
Channel Sounding. A Courier session has no encrypted link. For ranging,
gateway and device make a key that exists for this session only:

- They pair with LE Secure Connections. This profile permits the
  association model Just Works, because device and gateway do not know
  each other.
- Both sides MUST pair without bonding. They MUST NOT distribute an
  Identity Resolving Key, an identity address or a signing key. Each of
  these values would link the sessions of a device.
- Both sides MUST delete the keys of the link at the end of the session.
- The encryption of the link authenticates nobody. Device, gateway and
  server MUST treat every message as in a session without it.
- The characteristic of Section 4.2 stays accessible without encryption.

### C.6. Procedure

The gateway is the initiator and the device is the reflector. The device
offers the Ranging Service [BT-RAS], and the gateway reads the results
of the device as the Ranging Profile [BT-RAP] defines. The gateway
computes the distance. This document defines no algorithm.

1. The gateway starts the pairing after it received an END of the
   device. Messages therefore have priority over ranging.
2. Gateway and device SHOULD use the highest security level of Channel
   Sounding that both support.
3. The gateway does not send its last END before ranging is complete or
   failed.
4. The start of the first pairing in a session extends the inactivity
   limit of 5 s (Section 4.4) once by 5 s. The limit of 30 s for the
   session does not change.
5. If pairing or ranging fails, the gateway sends the sighting without
   key 16. It does not try again in this session.
6. The gateway sends the distance in the sighting of a sync. The
   sighting interval of Section 6.4 does not apply to this sync.
   Section 6.3 omits the sighting of an EID with an uplink in the same
   request, unless the sighting has a location. A sighting with key 16
   and without a location therefore goes into a second request. The
   `age` of the sighting is the age of the measurement.

A device with one connection does not advertise during a session.
Several gateways therefore measure one after the other. For a device
that moves, the server MUST take the different `age` values into
account.

### C.7. Trust and Privacy

- Distances and positions are untrusted statements of a gateway, like
  all other values of a sighting. The rule of Section 2.2 applies: a
  server does not use them for a security decision, for example to open
  a lock. Channel Sounding makes an attack on the radio link more
  difficult. It does not help if the gateway itself reports a false
  distance.
- The gateway learns its distance to the device. A gateway that hears
  the device already knows that it is near.
- A `position` identifies a gateway that does not move. A gateway MUST
  NOT send it before its operator configured it for this `server-name`.
  A gateway on a personal device MUST NOT send it.
- A device that a person carries shows where the person is. The
  application MUST switch ranging on only for a purpose that this person
  or the operator of the site knows. The server MUST limit the retention
  of distances and positions like that of sightings (Section 8.9).

### C.8. Position for Other Systems

`zone` names a coordinate system that the operator defines, for example
one hall. The server computes the position of the device in this system.
A server can give this position to other systems, for example to a hub
for locating systems [OMLOX]. That interface is not part of Courier.

### C.9. Values and Sizes

| Parameter | Value | Section |
|-----------|-------|---------|
| Ranging in the device | off, until the server switches it on | C.4 |
| TTL of a ranging request | at most 900 s | C.2 |
| Use of a ranging request | once per EID | C.4 |
| Window for the median of the RSSI | 5 s | C.3 |
| Extension of the inactivity limit | 5 s, once per session | C.6 |

| Item | Bytes |
|------|-------|
| Sync request, one sighting with RSSI | 21 |
| The same with a distance of 4.12 m | 27 |
| The same with a distance and a position in zone `hall-3` | 45 |
| Sync response, one ranging request with one tag | 19 |

### C.10. State of This Profile

Nothing of this profile is implemented or measured. These questions are
open:

- If phones permit a pairing without bonding and without a dialog for
  the user.
- If pairing and measurement complete within the time that a passing
  gateway is in range.
- The energy per measurement, and the accuracy in halls with metal.


## Appendix D. Open Issues

This appendix is informative. It lists the points that this version of
the document does not define. The author has not decided them. Entry D-1
is the most urgent one. The entries D-2 to D-16 concern security. The
entries D-17 to D-31 concern interoperability. The entries D-32 and D-33
concern security. The entries D-34 and D-35 concern Section 6.8.

The column "Present implementation" states what the implementation in
the repository of this document does. It gives the gap number of the
list in Section 9 of the file `ARCHITECTURE.md` of that repository. That
behaviour is not normative. `ARCHITECTURE.md` lists further gaps of the
same kind.

| ID | Section | Question | Consequence | Present implementation |
|----|---------|----------|-------------|------------------------|
| D-1 | 4.1 | Which profile is mandatory before the Bluetooth SIG assigns the 16-bit UUID? The term "product" has no definition. | No profile is mandatory at this time. A device and a gateway of two implementers can have no profile in common. | The device software for Zephyr registers only Profile L. |
| D-2 | 5.4, 8.3, 8.4 | Does a receiver accept a `message_3` or an OSCORE option that is not in the shortest encoding? | EDHOC does not authenticate the CBOR header of `message_3`. A gateway can encode a copy again. The copy verifies and has another `req-hash`. The server then discards the genuine copy in step 2 of Section 5.4. | The server accepts only the deterministic encoding of `message_3`. A receiver accepts only `09 00 kid` in a request and an empty option in a response (gaps 1, 2). |
| D-3 | 8.3 | Is SHA-256(`message_1`) alone the key of a handshake session in the server? | A registered device can send the `message_1` of another device as its own key update. The other handshake then gets no `message_2` for up to 72 h. | The key is the kind of the handshake, the device for a key update, and SHA-256(`message_1`) (gap 48). |
| D-4 | 5.5, 8.5 | How does the order rule for downlink requests apply across CUR and PREV? | Each context set has its own indexes. A request under PREV that a gateway held back can take effect after a newer request under CUR. | After the device processed a request under CUR, a new request under PREV gets 4.09 (gap 19). |
| D-5 | 5.1, 8.5 | When does a server send the unprotected 4.01 response? | The second recovery condition depends on this response. An index that left the window and a lost context look the same to the server. | The server discards a processed index inside the window without a response. An index outside the window gets the 4.01 (gap 35). It checks before the response that no other instance changed its storage. |
| D-6 | 8.6 | Does a home record that names another binding of the device change the credentials of that binding? | The server of one binding can replace the pinned credentials of another binding. | The credentials of the other binding stay. The device continues with step 5 (gap 51). |
| D-7 | 4.6 | Does a failed consent check for one name stop connections to all devices with the same hint? | A BLE node that presents a failing name with the hint of a genuine server stops the connections of this gateway to devices of that server. The time is 5 minutes to 24 h for each presentation. | The gateway follows the text (gap 47). |
| D-8 | 8.2 | What does a device do with a `C_R` that does not have 4 bytes, and a receiver with a critical EAD item? Do the `kid_R` values of two `CRED_R` in one record differ? | A `C_R` equal to `C_I` gives both directions of the base context the same Sender ID. Two implementations can accept different messages. | The device discards a `message_2` whose `C_R` does not have 4 bytes. A receiver rejects a message with a critical EAD item (gaps 15, 50). |
| D-9 | 6.1 | Does the address filter accept IPv6 addresses outside 2000::/3 and addresses in the NAT64 prefix? | The registries do not list all address space that is not globally reachable. A gateway can send requests to such an address. | The gateway refuses addresses outside 2000::/3. For 64:ff9b::/96 the embedded IPv4 address also passes the filter (gap 55). |
| D-10 | 3.1 | Which test finds an IP address literal in a `server-name`? | Two implementations can accept different names. | A name whose last label has only digits is invalid, for all parties (gap 13). |
| D-11 | 8.4 | How many indexes does the device reserve per write? | Each reboot skips the rest of a reservation. With 16 indexes per write, four reboots without a verified response use all 64 indexes above U. | The device reserves a third of the indexes that remain, at least 1 and at most 16 (gap 17). |
| D-12 | 5.4, 8.5 | How does a device without a clock that survives a reboot measure the 96 h and the 30 days? | The retention times of responses and of PREV differ between implementations. | The device uses its time of operation from the EID counter. Time without power does not count (gap 18). |
| D-13 | 3.3 | What does a device do after the loss of its stored counter value? | A device that starts at a lower counter value repeats EIDs. A party can then link the device across rotation periods. | The device does not start (gap 23). |
| D-14 | 5.3, 8.4 | Does the limit of 4 downlink requests count the requests under PREV? | The server and the device can count different numbers of open requests after a key update. | The server counts across CUR and PREV. |
| D-15 | 8.7 | When does a handshake of the claim count? Which `ctl-up` version does a claim use? Is an "empty `ctl-down`" an empty map or no payload? Does the window permit a second attempt after a wrong code? | A tool and a device of two implementers can fail to complete a claim. | A handshake counts from a verified `message_2`. The device sends version 0. An unusable record gives result 1 (gaps 27, 57). |
| D-16 | 1.3, all | Which rules in the present tense are requirements, and of which level? Several key words have a subject that is not an implementation, or no bound that a test can check. | A reader cannot tell a requirement from a description in these places. Examples without a bound are the retention of sightings (Section 8.9) and the limits of the server (Section 6.6). | Not applicable. |
| D-17 | 4.4 | How does the device know that an END of the gateway is void? | The answer depends on what the gateway received after it sent END. The device cannot see this order. The two sides can disagree about the end of the session. | The device treats an END of the gateway as void while one of its messages has neither ACK nor NACK (gap 54). |
| D-18 | 4.4, 6.4 | Does the gateway hold its END back while a sync after status 2 is due? | For 2 s after status 2 no sync is outstanding. Rule 3 then lets the gateway send END, and the device disconnects before the further sync. | The gateway holds END back during the consent check, the collection time of 100 ms and the syncs after status 2 (gap 21). |
| D-19 | 4.3, 4.4 | What is the effect of the second WAIT in a session, and of `seconds` of 0 or above 10? | The table of timeouts applies the extension once. Device and gateway can use different time limits. | The device accepts at most 2 WAIT frames, ignores 0 and counts values above 10 as 10 (gaps 12, 21). |
| D-20 | 4.3 | What does a receiver do with bit 4 = 1 in a MSG header, a segment with another `num`, a segment without a first segment, a CTRL frame with a wrong length, and an uplink outside 4 to 1152 bytes? | Two implementations can discard different frames. A sender does not learn if the receiver took the message. | The receiver ignores bit 4 and extra bytes of a CTRL frame. It discards the incomplete message on another `num`. The gateway sends NACK with reason 1 for the uplink (gaps 8, 9, 11, 40). |
| D-21 | 2.4, 4.2 | Does the gateway disconnect after an `info` with an unknown version or with malformed CBOR? | A gateway that stays connected uses connection time and the token of the device without a result. | Not recorded as a gap. |
| D-22 | 4.3 | Do the NACK reasons 1 and 2 cause different reactions of the device? | The text gives both reasons the same effect. | The device treats all reasons alike (gap 22). |
| D-23 | 6.4 | What is the retry time after status 1? What does a gateway do after 413 for a request with one item, with a downlink TTL above 86400 s, and with an interval of 0 in key 3? | Gateways of two implementers can load a server in different ways or lose an uplink. | The retry time is 60 s, doubling up to 1 h. The gateway keeps the item after 413, uses 86400 s for a larger TTL and at least 60 s for the interval (gaps 14, 30, 31, 34). |
| D-24 | 6.3 | What are the least value of the downlink budget, the result of a response above the budget, the effect of `age` null on the tag formula, the ranges of RSSI and coordinates, and the rounding for "coarse"? | Servers and gateways of two implementers can drop different downlinks or sightings. | A budget below one message gets no downlink. The gateway drops downlinks above the budget. `age` null counts as 0. The server drops a value outside the range and keeps the sighting (gaps 37, 39, 43, 49). |
| D-25 | 4.6 | What is the connection budget after a reboot? Does the hold-down apply to every EID of a session? | Devices differ in their protection against a drain of the battery. Gateways differ in the time before the next connection. | The budget starts full. The hold-down applies to all EIDs of the session (gaps 24, 32). |
| D-26 | 4.5, 8.4 | Which state has an application uplink that waits without an index? | The uplink has no state in Section 4.5. Implementations can set `DATA_READY` for it or not. | The uplink does not count as QUEUED (gap 53). |
| D-27 | 5.3 | Does the response to a downlink request stay in the uplink queue after an ACK? | The states of Section 4.5 fit requests only. Devices can offer such a response again or not. | Not recorded as a gap. |
| D-28 | 7.3, 7.5 | What does the device do after BLOB-STATUS with state 2 or 3, and with an unknown state? | Devices can end the session or wait until a timeout. | The device ends the transfer for an unknown state like "not available" (gap 56). |
| D-29 | 9 | Which parameters are constants that both sides share, and which are defaults? Section 9 does not list the wake limit of 6, the token lengths, the collection times of 100 ms and 2 s, the retry times and the cache shares. | A change of a shared constant, for example an index window or the limit of 98 tags, stops the communication between two implementations. | The constants of the crate `courier-core` equal Section 9. |
| D-30 | 1.5 | How are `uint8(L)` and the string literals of the hash inputs encoded? The hint uses a separator of 0x00. The tag and `EID_hs` do not. | The test vectors of Appendix B fix the present encoding. The text alone does not. | The literals are ASCII without a terminator. `uint8(L)` is one byte. |
| D-31 | 8.5, 8.9 | Does "RECOMMENDED" in the list of Section 8.5 apply to the 30 days or to the start of the key update? Section 8.9 permits a separate BLE address per entry. Sections 3.3 and 4.1 name one address. | Devices can differ in the interval of the key update and in the number of addresses. | The constant for the key update interval is 30 days. |
| D-32 | 5.6, 8.5 | Does the server tell the device under CUR which context set it held before the recovery? | The 4.01 response that ends an uplink under PREV is not authenticated. A gateway that relays a recovery can therefore end uplinks (Section 8.8). An optional key in the `ctl-down` of the response to the combined request could carry the first uplink `kid` of the set that the handshake replaced. If it equals PREV of the device, the server still has the set, and a 4.01 response ends nothing. If it differs or says "none", the device ends the uplinks under PREV at once and needs no 4.01 response. A receiver ignores an unknown key, so old devices and servers continue to work. | The device uses the 4.01 response (Section 8.5). The key does not exist. |
| D-33 | 5.6, 8.6 | How does a device prefer the reserve key after a theft of the first key? | Both credentials have equal rights. An attacker with the stolen first key can complete a recovery and replace the home record, also with the largest version, before the operator reaches the device. A rank per credential could prevent this: the device stores the rank of the credential that authenticated the context, and a record that arrived under a higher rank cannot be replaced under a lower rank. A handshake with the reserve key then takes the device back from the attacker. The rule needs a limit for the version, for example a largest step per record, or a separate version per rank. Otherwise an attacker uses the largest version and blocks the operator. With a rank, the theft of the reserve key is worse than the theft of the first key, so the operator must keep it offline. The rank needs a new key in the home record, and old devices ignore it. | The device treats both credentials the same and accepts each higher version (Section 8.6). |
| D-34 | 6.8 | How does a gateway in the cloud of one operator, or a group of gateways behind one address, share the limit per source address? | A server that limits open wait requests per source address can refuse honest gateways behind one NAT. These gateways then work as without wait. | The server permits 32 open requests per source prefix by default. The value is a setting. |
| D-35 | 6.8 | Is 5 s the correct time before the other gateways get a downlink request? | A connection with BLE often takes longer than 5 s. Two or more gateways can then connect to one device one after the other, and each connection uses a token of its budget (Section 4.6). A longer time gives a hostile gateway a longer delay. | The time is a constant of 5 s. It is not measured with several gateways. |


## Appendix E. Change Log

This appendix is informative. It lists the changes of normative text
since the first public version of this document.

| Change | Section | Text | Reason |
|--------|---------|------|--------|
| CR-35 | 4.6, 6, 6.1, 6.8, 8.8, 8.9, 9 | New OPTIONAL resource `/.well-known/courier/wait` and key 4 in `consent`. A gateway that receives a downlink with `wake` connects at once to a device that it received in the last 60 s. | A downlink request for a device near an online gateway waited for the next sighting, up to 900 s. |
| CR-33 | 3.3, 8.4 | A device SHOULD queue a control request when an application uplink waits for an index. | A device that deleted 56 uplinks before their responses arrived sent nothing for up to 7 days. |
| CR-01 | 5.4, 6.4 | Step 3 records the request and stores the response in one atomic write. The response leaves the receiver only after the write succeeded. An application that does not declare its effects as part of the write gets the request after the record, as before. Status 1 also covers a failed write. The former text recorded the request first and stored the response later in all cases. | A server that stopped between the two writes lost the uplink for its application, and the device never got a response. |
| CR-32 | 4.5, 5.1, 8.5, 8.8 | After a recovery, a 4.01 response ends an uplink under PREV. The conditions are in Section 8.5. A server sends no 4.01 response for an unknown context if it is not sure that its state is the present one. | The old uplinks filled the queue of the device after the first recovery. The device then sent no new uplink, and a second recovery 24 h later was necessary. In a simulation the devices returned after 48 h instead of 24 h. |
| CR-19 | 8.5, 8.8, 9 | The time without a verified response before a 4.01 starts a recovery is `T_401`, 1 h to 24 h with the default 24 h. It was fixed to 24 h. The text names the clock, and the lower limit that follows from the reporting interval. | A device of a machine that no person carries can return earlier after its server lost its contexts. The privacy cost depends on the use of the device, so its maker decides. |
| CR-34 | 8.6 | A `release` under CUR while the server holds NEXT deletes CUR and PREV and keeps NEXT for at most 96 h. A `release` under PREV deletes nothing. The text states the end of the open downlink requests. | A device that moved between two names of one server sent the `release` before it used the new set. The server deleted the new set, and the device needed a recovery after 24 h. |
| Reserve key | 8.6 | The text states what a second `CRED_R` value gives after the loss and after the theft of the first key. The operator MUST keep the private key of the reserve offline. The behaviour of the device does not change. | The former text named only the change of the key. A reader could conclude that a reserve key ends the use of a stolen key. |
