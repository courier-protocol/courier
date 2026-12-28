# Changelog

The version is the value `version` in `Cargo.toml`. All crates have the same
version. Below 1.0 each version can change the protocol and the interfaces.

## Unreleased

Added:

- `courier_rs_bind2()` in the C interface: a binding with a second credential of the
  server. The specification states what a reserve key gives after a loss and after a
  theft (Section 8.6).
- Gateway option `--allow-private-for NAME`, and `ClientConfig::allow_private_for`: a
  server in the own network without a change of the address filter for other names.

Changed:

- `ClientConfig` of `courier-net` is `#[non_exhaustive]`. Start with
  `ClientConfig::default()` and set the fields.

## 0.1.0

First release. Alpha software: no independent expert examined the cryptography.

Content:

- Protocol specification `spec.md`, a draft
- Crates for the device (`no_std`), the gateway and the server, with adapters for
  Bluetooth and HTTPS
- C interface of the device stack for `courier-zephyr`
- Programs `courier-setup`, `courier-server` and `courier-gateway` for a test
  without hardware, `courier-suit-tool` and `courier-seal-tool` for tests of the
  firmware update and of the content seal
- Simulator with simulated time

Corrected shortly before the release:

- The device core queues a control request while an uplink waits for an index.
- The oldest supported Rust is 1.89. The documents named 1.88, but two
  dependencies do not build with it.

Known limits:

- The 16-bit service UUID, the EDHOC exporter label and the well-known URI are
  placeholders.
- The dependency tree contains `crypto-bigint` 0.5.5 with the advisory
  RUSTSEC-2026-0387. The EDHOC library prevents the update.
- The program files of this release had no test with a Bluetooth adapter.
- The crates are not on crates.io.

[Limits and known problems](https://github.com/courier-protocol/courier/blob/main/docs/limits.md)
has the complete list.
