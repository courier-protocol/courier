# Courier Protocol: Rationale

**Status:** informative. This document is not normative.

The specification of the Courier protocol is [`spec.md`](../spec.md). It
is the only normative document. This document gives reasons for the
design, the drawbacks of the design, the alternatives and the open
questions. Where this document and the specification differ, the
specification is correct.

Section numbers in this document refer to the specification. The
references in square brackets are in Section 5 of this document or in
Section 11 of the specification.

## 1. Reasons for Parts of the Design

### 1.1. Trust anchor of the consent check

Section 6.1 of the specification defines the consent check. The trust
anchor of the check is the Web PKI of the gateway platform. A statement
signed only with a key of the server would not be sufficient. An
attacker can sign a statement for its own name and point that name at
the address of a victim. The victim cannot present a certificate for the
name of the attacker.

### 1.2. Open connection from gateway to server

Section 6.2 recommends that a gateway keeps the connection to a server
open while devices of this server are in range. A new connection costs a
DNS lookup and several round trips. [HOTNETS25] measured with one
stationary or carried receiver how long other BLE devices stayed in its
range. The mean times of the eight measurements are 1.48 to 5.09 s and
the medians are 0.45 to 1.50 s.

### 1.3. Key update with a new handshake

Section 8.5 defines the key update as a new EDHOC handshake. KUDOS and
EDHOC_KeyUpdate are not used. KUDOS is not published and has no
Diffie-Hellman exchange. With EDHOC_KeyUpdate a leaked key exposes all
later keys.

### 1.4. No CoAP option for the location

Section 10 states that the specification defines no CoAP option and no
CoAP Content-Format. The Location-Info option of earlier drafts is
removed. A server discards an unknown option outside OSCORE ([RFC8613]
Section 4.1), so the option had no effect. A gateway would also have to
parse messages to add it.

### 1.5. Transfer time of a firmware image

Appendix A defines the firmware update profile. Transfer time is not
measured. With the mean rate of 21.5 kB/s that [HOTNETS25] reports for
its prototype, 1 MiB needs about 49 s of transfer, spread over several
sessions.

## 2. Drawbacks

- **No implementation and no measurement.** Timers, limits and window
  sizes follow from assumed storage times. [HOTNETS25] reports mean
  times in range of 1.5 to 5 s and medians of 0.45 to 1.5 s. This leaves
  little time for connection, `info`, sync and response. First contacts
  with a gateway that has no open connection to the server will often
  complete only on the deferred path.
- **Latency.** A downlink waits until a gateway is near the device. A
  first handshake through offline gateways needs three transfers in
  sequence. Courier does not suit control with latency requirements.
- **Gateway supply.** Delivery depends on the density of gateways. The
  protocol gives a gateway operator no incentive. Possible operating
  models are a community network, or gateway functions inside the apps
  and products of device vendors. Incentives are outside the protocol.
- **New security mechanisms.** The context per request (Section 8.4),
  the response cache (Section 5.4) and the handshake rules of
  Section 8.3 are not standard and are not reviewed. OSCORE and EDHOC
  libraries need changes for them.
- **Offline delivery against privacy.** Tags let a gateway deliver a
  downlink without Internet access. They also let the holder recognize
  the device for up to 24 h (Section 8.9). The server has one setting
  per device for this trade.
- **Energy of an idle device.** The control request per 24 h and the
  re-offer timer with a limit of 1 h cost connections. Their energy is
  not measured.
- **Dependencies.** A server needs a public DNS name and a Web PKI
  certificate. Profile S needs a UUID that one Bluetooth SIG member
  owns. This is the only central assignment in the design.
- **Cryptography on the device.** The device needs P-256, AES-CCM and
  SHA-256. This excludes Class 0 devices [RFC7228]. [HRISTOZOV21]
  measures the energy of EDHOC runs on an nRF52832 with another
  implementation. The cost of method 3 on the target devices is not
  measured.

The first item has the state of the specification of 2026-12-23. An
implementation now exists in the repository. [`docs/limits.md`](limits.md)
lists what was tested and what was measured.

## 3. Alternatives

- **IPv6 over BLE [RFC7668]:** gives the device an IP address through a
  border router. The device then depends on the router for reachability,
  the address changes with the router, and stored delivery through
  offline gateways does not exist.
- **CoAP over GATT [COAP-GATT]:** defines CoAP between two BLE nodes.
  The draft expired, has no segmentation and no forwarding by a third
  party. Courier uses the same message format without Message ID.
- **Gateways with a fixed server (Golioth Pouch, vendor tunnels):** the
  gateway or the cloud belongs to one operator. This removes discovery
  and consent, and it removes the goal of this protocol.
- **DTLS or TLS between device and server:** needs a live path for the
  handshake and for each record sequence. It does not survive storage in
  a gateway.
- **Pre-shared OSCORE keys:** the earlier draft made them mandatory.
  They give no forward secrecy, the server database holds every device
  key, and a previous server keeps the key after a change of owner.
- **MQTT-SN:** needs a trusted gateway and gives no end-to-end
  protection through it.

## 4. Unresolved Questions

- **Review of the new security mechanisms** (Sections 5.4, 8.3 and 8.4),
  and a test with an OSCORE library that the derived contexts and the
  empty Sender ID work as specified.
- **Phone behaviour.** Scanning in the background on iOS and Android,
  the cost of GATT discovery per session, loss of Write Without Response
  frames in phone stacks, the Flags value in `ADV_NONCONN_IND`, and the
  real contact time are not tested. The frame layer has no
  retransmission. A test decides if that is sufficient.
- **Ranging** (Appendix C). The profile is not implemented. The pairing
  for each session is not tested on phones.
- **EID window.** The window rules of Section 3.3 are not tested. They
  assume a device clock within 2 % and at most two reboots between two
  pieces of evidence.
- **Availability against a gateway that stays near the device.** Such a
  gateway can take every offer and every connection token. The protocol
  limits the energy and the duration of single steps, not this attack.
- **Bounded delay without a round trip.** Echo needs a second exchange.
  A request with an expiry time in device time would need one exchange,
  but also a new CoAP option and a clock report from the device. It is
  not part of version 1.
- **Server push.** An online gateway could keep a connection on which
  the server sends downlinks at once. Version 1 has only the request
  from the gateway.
- **Recovery from a compromised server key** without contact to each
  device.
- **Quantum-resistant key exchange.** The EDHOC suites for it are not
  published, and their messages are larger by an order of magnitude.
- **Blobs above 1 MiB**, differential updates and the encoding of the
  owner label.
- **Padding** of messages against traffic analysis.

[`issues.md`](../issues.md) lists the open issues of the specification
in its section R.

## 5. References

All references of this document are informative.

- **[RFC7228]** Bormann, C., Ersue, M., and A. Keranen, "Terminology for Constrained-Node Networks", RFC 7228.
- **[RFC7668]** Nieminen, J., et al., "IPv6 over BLUETOOTH(R) Low Energy", RFC 7668.
- **[RFC8613]** Selander, G., Mattsson, J., Palombini, F., and L. Seitz, "Object Security for Constrained RESTful Environments (OSCORE)", RFC 8613.
- **[COAP-GATT]** Amsüss, C., "CoAP over GATT", draft-ietf-core-coap-over-gatt-00. Expired on 2026-10-24.
- **[HOTNETS25]** Bellon, A., Despres, T., Dutta, P., Pannuto, P., and S. Ratnasamy, "The Case for Crowd-Sourcing Communication to BLE-Only Devices", HotNets 2025.
- **[HRISTOZOV21]** Hristozov, S., et al., "The Cost of OSCORE and EDHOC for Constrained Devices", 2021.
