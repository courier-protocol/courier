<p align="center">
  <img src=".github/assets/banner.png" alt="Courier" width="100%">
</p>

<p align="center">
  <a href="docs/introduction.md">Introduction</a>
  · <a href="docs/first-run.md">First run</a>
  · <a href="docs/README.md">Documentation</a>
  · <a href="https://courier-protocol.github.io/courier/">Specification</a>
  · <a href="whitepaper/courier-whitepaper.pdf">Whitepaper</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-Apache--2.0-00747a" alt="License: Apache-2.0">
  <img src="https://img.shields.io/badge/status-alpha-b83219" alt="Status: alpha">
  <img src="https://img.shields.io/badge/Rust-1.89%2B-1f3148" alt="Rust 1.89 or newer">
</p>

Courier is an open protocol. It brings the messages of a battery-powered
Bluetooth device to a server on the internet. The device does not need an
internet connection of its own. Any gateway near the device can carry the
messages: a phone, a computer or a small box on the wall.

```mermaid
flowchart LR
    D[Device] <-->|Bluetooth LE| G[Any gateway]
    G <-->|HTTPS| S[Your server]
    D <-. encrypted from end to end .-> S
```

The device encrypts each message for its server. A gateway cannot read, change
or forge a message, so you do not have to trust it.

> [!WARNING]
> Courier is alpha software, and the specification is a draft. No independent
> expert examined its cryptography. Do not use it to protect real data.

## Features

- **End-to-end encryption.** The device and the server make the keys with EDHOC
  ([RFC 9528](https://www.rfc-editor.org/rfc/rfc9528)). OSCORE
  ([RFC 8613](https://www.rfc-editor.org/rfc/rfc8613)) protects each CoAP message.
- **Any gateway.** A device does not have to know a gateway, and there is no
  pairing.
- **More than one server.** One gateway carries messages for servers of different
  operators.
- **Offline operation.** The device stores its messages until a gateway comes.
- **Messages in both directions.** The server can send commands and data.
- **Firmware transfer.** An optional part transfers large data and verifies signed
  SUIT manifests.

## Quick start

You do not need hardware for this procedure. You need Rust 1.89 or newer, a C
compiler and libclang. The [releases](https://github.com/courier-protocol/courier/releases)
contain the programs for Linux and macOS. With these programs you do not need a
build: use `./courier-setup` in place of `cargo run -p courier-demo --bin courier-setup`.

1. Get the code.

   ```
   git clone https://github.com/courier-protocol/courier
   cd courier
   ```

2. Make the keys and start the server.

   ```
   cargo run -p courier-demo --bin courier-setup
   cargo run -p courier-demo --bin courier-server
   ```

3. Start the gateway in a second terminal. It contains a virtual device.

   ```
   cargo run -p courier-demo --bin courier-gateway -- --ca target/demo/ca.pem \
       --resolve iot.example.com=127.0.0.1:8443 --allow-private \
       --virtual-device target/demo
   ```

The server shows the messages of the device. To send a message to the device,
write a line in the terminal of the server. The transfer can take more than a
minute, because the gateway waits for 60 seconds between two sessions.

[First run](docs/first-run.md) explains each step. To use a board, continue with
[First device](docs/first-device.md).

## Project status

| Part | State |
|------|-------|
| Logic of the device, the gateway and the server | Unit tests and simulated scenarios pass |
| Gateway on a Raspberry Pi 3B | Operates on hardware |
| Gateway on an iPhone 14 Pro | Operates on hardware with [courier-mobile](https://github.com/courier-protocol/courier-mobile) |
| Device on a Thingy:53 (nRF5340) | Operates on hardware with [courier-zephyr](https://github.com/courier-protocol/courier-zephyr) |
| Device on an nRF54L15 DK | The build passes. No test on hardware |
| Gateway in a container | Tests with a simulated Bluetooth adapter pass. No test on hardware |
| Storage of the server | In memory only. The trait `Store` lets you add a database |

The 16-bit service UUID, the EDHOC exporter label and the well-known URI are
placeholders. They need a registration.
[Limits and known problems](docs/limits.md) has the test results and the missing
parts.

### Known problems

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

## Documentation

| Document | Content |
|----------|---------|
| [Introduction](docs/introduction.md) | The problem and the idea |
| [Journey of a message](docs/journey.md) | The path from the device to the server |
| [Gateway](docs/gateway.md) | How to operate a gateway |
| [Server](docs/server.md) | How to build a server |
| [Security](docs/security.md) | What the encryption protects, and what it does not protect |
| [Limits](docs/limits.md) | Test results, missing parts and known problems |
| [Glossary](docs/glossary.md) | Technical terms |
| [Specification](https://courier-protocol.github.io/courier/) | The protocol, byte by byte, with all versions and the open issues |
| [Rationale](docs/rationale.md) | Reasons for the design, drawbacks, alternatives and open questions |
| [Architecture](ARCHITECTURE.md) | Crates and interfaces of the implementation |
| [Changelog](CHANGELOG.md) | Changes of each version |
| [Release](RELEASING.md) | Procedure of a release |

## Repository layout

| Path | Description |
|------|-------------|
| [`spec.md`](spec.md) | Protocol specification. It is the single source of truth for the protocol: where the code or another document differs, `spec.md` is correct. |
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
| `crates/courier-zephyr` | C interface of the device stack (`no_std`). The repository [courier-zephyr](https://github.com/courier-protocol/courier-zephyr) uses it |
| `crates/courier-seal` | Optional encryption of a payload for a receiver behind the server (`no_std`). Experimental. |
| `deploy/raspberry-pi/` | Gateway for the Raspberry Pi: build, systemd unit, guide |
| `deploy/container/`, `deploy/kubernetes/` | Gateway in a container |
| [`docs/`](docs/README.md) | Documentation for a first contact with Courier |
| [`docs/zephyr.md`](docs/zephyr.md) | Design of the Zephyr device stack, state of 2026-12-23 |

## Tests

```
cargo test --workspace       # unit tests, scenarios, attacks, 32 random worlds
scripts/ci.sh                # format, clippy, tests and the embedded build
scripts/check-embedded.sh    # thumbv7em-none-eabihf, needs an ARM C compiler
scripts/check-advisories.sh  # RustSec advisories, needs cargo-audit
```

The simulator operates with simulated time and a random source with a seed. It
does not use a radio or a network.

```
cargo run -p courier-sim --example simulate                   # one short sequence
cargo run --release -p courier-sim --example sweep -- 60      # random worlds for 60 s
```

`sweep` shows the seeds that fail. The same seed gives the same sequence.

## Related projects

| Project | Function |
|---------|----------|
| [courier-zephyr](https://github.com/courier-protocol/courier-zephyr) | Library for devices with the Zephyr RTOS |
| [courier-mobile](https://github.com/courier-protocol/courier-mobile) | Gateway library for phone apps |
| [courier-inspector](https://github.com/courier-protocol/courier-inspector) | Records and shows Courier traffic |
| [dovecave-zephyr-sdk](https://github.com/dovecave-io/dovecave-zephyr-sdk) | Adds firmware updates, crash reports and measurements to the Zephyr library |

## Contribute

Read the [contribution guide](https://github.com/courier-protocol/.github/blob/main/CONTRIBUTING.md) before you
open a pull request. To report a vulnerability, follow the
[security policy](https://github.com/courier-protocol/.github/blob/main/SECURITY.md). Do not open a public issue
for a vulnerability.

## License

This repository has the license [Apache-2.0](LICENSE).
