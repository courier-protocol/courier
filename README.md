<h1><img src="logo.png" alt="Courier logo" width="64"> Courier</h1>

Courier tunnels CoAP messages protected by OSCORE over Bluetooth Low
Energy.  Battery-powered IoT devices without IP connectivity communicate
with servers via untrusted gateway intermediaries that opportunistically
deliver messages when encountering devices over BLE.

```
+--------+      BLE       +----------+     CoAP/UDP     +--------+
| Device | <-----------> | Gateway  | <--------------> | Server |
+--------+   GATT/L2CAP  +----------+                  +--------+
    |                                                       |
    |<------------ OSCORE (end-to-end) ------------------->|
```

Gateways are untrusted relays.  OSCORE encryption between device and
server means a compromised gateway cannot read, modify, or forge
messages.

## Status

Early development.  The protocol specification is highly unstable; the
implementations are not existing yet.

## Repository layout

| Path | Description |
|------|-------------|
| [`spec.md`](spec.md) | Protocol specification |

## License

[Apache-2.0](LICENSE)
