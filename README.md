<h1><img src="logo.png" alt="Courier logo" width="64"> Courier</h1>

Courier brings the messages of a battery-powered Bluetooth device to a server
on the internet. The device needs no internet connection of its own. Any
computer near it that has Bluetooth and an internet connection can carry the
messages. This computer is the gateway.

```
+--------+   Bluetooth    +---------+     HTTPS      +--------+
| Device | <------------> | Gateway | <------------> | Server |
+--------+                +---------+                +--------+
    |                                                     |
    |<----------- encrypted from end to end ------------->|
```

The gateway needs no trust, because the device encrypts each message for its
server. A gateway cannot read, change or forge a message.

If this is new to you, read the [documentation](docs/README.md). It starts with
the [problem and the idea](docs/introduction.md) and has a
[first run](docs/first-run.md) that needs no hardware. The rest of this page is
for readers who know the terms. In these terms, Courier carries CoAP messages
([RFC 7252](https://www.rfc-editor.org/rfc/rfc7252)) with OSCORE protection over
Bluetooth Low Energy GATT and HTTPS. EDHOC makes the keys. The
[glossary](docs/glossary.md) explains each of them.

## Status

Alpha. The protocol specification is a draft and can change.

The Rust implementation in `crates/` is experimental. It is not reviewed.
The specification defines three new security mechanisms. They are one OSCORE
context per request, a response cache in front of OSCORE, and an EDHOC session
that survives a failed `message_3`. They have no cryptographic review. Do not
use the code to protect real data.

This repository contains the specification and the code. There is no finished
program for download. You build the programs from the source.

| Part | State |
|------|-------|
| Device, gateway and server logic | Implemented as state machines without I/O. Tested with unit tests and in the simulator. |
| Blob transfer, firmware messages | Implemented as optional features. `crates/courier-suit` verifies signed SUIT manifests of one fixed structure. The simulator uses a signed test format in their place. A signed update over real Bluetooth was successful. |
| HTTPS between gateway and server | Implemented. Tested on the loopback interface with a private CA, and with one public server. |
| BLE central of the gateway (`btleplug`) | Ran with the built-in Bluetooth of a Raspberry Pi 3B, and with a virtual Bluetooth controller in an emulated ARMv7 machine. Not tested with a radio on macOS. |
| Device on a microcontroller | The logic and an example firmware build for `thumbv7em-none-eabihf`. |
| Device on Zephyr | The [Courier library for Zephyr](../courier-zephyr/README.md) with a C API and drivers. It is a repository of its own, which must be beside this one and has no public address yet. On `native_sim` its samples ran against the gateway and the server: key exchange, messages in both directions, restart, offline delivery. Keys are stored without hardware protection. |
| Firmware update and crash reports on Zephyr | Not in this project. The [Dovecave SDK](../dovecave-zephyr-sdk/README.md) adds them on top of the library: signed firmware update with MCUboot, tested on `native_sim`. The library verifies the manifest and the image. |
| Zephyr device on a Thingy:53 (nRF5340) | Ran over real Bluetooth, with the nRF Connect SDK 3.3.0. The application of this test is the sample `dovecave` of the Dovecave SDK. |
| Zephyr device on an nRF54L15 DK | The images build. Nobody ran them on the board. |
| Gateway on a Raspberry Pi | Program, systemd unit and guide in `deploy/raspberry-pi/`. The program ran on a Raspberry Pi 3B with Raspbian 11, without the systemd unit. After a broken connection the Bluetooth chip can stop to answer. The gateway does not repair this. |
| Gateway in a container | Image and manifests in `deploy/container/` and `deploy/kubernetes/`. Tested with a simulated BlueZ. Not tested with a real adapter. |
| Test on hardware, 2026-12-25 | Thingy:53, Raspberry Pi 3B and a public server: values, commands, signed update, automatic return to the old image, crash reports, log lines. The firmware transfer ran at about 2 KB/s. Details: [`docs/limits.md`](docs/limits.md). |
| Storage of the server | In memory only. A `Store` trait exists for a database. See [Build a server](docs/server.md). |

Values that need a registration (16-bit service UUID, EDHOC exporter
label, well-known URI) are placeholders.

Known open points of the implementation:

- A workspace that builds `courier-security` needs the profile entries
  `overflow-checks = false` for the package `lakers-shared`, as in the root
  `Cargo.toml`. Without them a device with overflow checks panics on a
  crafted message of an unauthenticated peer. `ARCHITECTURE.md`,
  Section 4.2, has the reason.
- The dependency tree contains `crypto-bigint` 0.5.5 with the advisory
  RUSTSEC-2026-0387 (timing). The EDHOC library prevents the update.
- The HTTPS front end limits request times and connections per source
  prefix. Behind a reverse proxy these limits see only the address of the
  proxy.

## Repository layout

| Path | Description |
|------|-------------|
| [`spec.md`](spec.md) | Protocol specification |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Crates, interfaces, dependencies, plan and scope of the implementation |
| `crates/courier-core` | Byte layouts, CBOR messages, identifiers, constants (`no_std`) |
| `crates/courier-security` | EDHOC and OSCORE layer on `lakers` and `liboscore` (`no_std`) |
| `crates/courier-device` | Device logic (`no_std`) |
| `crates/courier-gateway` | Gateway logic |
| `crates/courier-server` | Server logic |
| `crates/courier-sim` | Simulator with simulated time, end-to-end tests |
| `crates/courier-ble`, `crates/courier-net` | Adapters for BLE and HTTPS |
| `crates/courier-demo` | Demo programs: gateway, server, virtual device |
| `crates/courier-firmware-example` | Example main loop for a Cortex-M4F |
| `crates/courier-suit` | SUIT manifest processor (`no_std`), author tool `courier-suit-tool` for test releases |
| `crates/courier-zephyr` | C interface of the device stack (`no_std`). The Zephyr module that uses it is the repository `courier-zephyr`. |
| `crates/courier-seal` | Optional encryption of a payload for a receiver behind the server (`no_std`). Experimental. |
| `deploy/raspberry-pi/` | Gateway for the Raspberry Pi: build, systemd unit, guide |
| `deploy/container/`, `deploy/kubernetes/` | Gateway in a container |
| [`docs/`](docs/README.md) | Documentation for a first contact with Courier |
| [`docs/zephyr.md`](docs/zephyr.md) | Design of the Zephyr device stack, state of 2026-12-23 |

## Build, test and simulate

The build needs Rust 1.88, a C compiler and libclang.

```
cargo test --workspace       # unit tests, scenarios, attacks, 32 random worlds
scripts/check-embedded.sh    # thumbv7em-none-eabihf, needs an ARM C compiler
scripts/check-advisories.sh  # RustSec advisories, needs cargo-audit
deploy/raspberry-pi/build.sh # gateway for the Raspberry Pi, needs Docker
```

The simulator runs the device, gateway and server code with simulated time
and a seeded random source. It uses no radio and no network.

```
cargo run -p courier-sim --example simulate                   # one short sequence
cargo run --release -p courier-sim --example sweep -- 60      # random worlds for 60 s
```

`sweep` prints the seeds that fail. The same seed gives the same run.

The demo runs the server and the gateway as two programs with HTTPS. The
option `--virtual-device` puts a device into the gateway process, so the
demo needs no radio. Run the two programs in two terminals.

```
cargo run -p courier-demo --bin courier-setup
cargo run -p courier-demo --bin courier-server
cargo run -p courier-demo --bin courier-gateway -- --ca target/demo/ca.pem \
    --resolve iot.example.com=127.0.0.1:8443 --allow-private \
    --virtual-device target/demo
```

A line on the standard input of the server goes to the device. The gateway
waits 60 s after a session before it connects again
([`spec.md`, Section 4.6](spec.md#46-connection-limits)), so a line can take
more than a minute.

Without `--virtual-device` the gateway scans for BLE devices. The
operating system can ask for the Bluetooth permission.

## License

[Apache-2.0](LICENSE)
