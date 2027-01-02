# Changelog

The version is the value `version` in `Cargo.toml`. All crates have the same
version. Below 1.0 each version can change the protocol and the interfaces.

## 0.3.0

Alpha software: no independent expert examined the cryptography.

Tested on 2 January 2027 with one Thingy:53 over real Bluetooth, and the gateway program on
a Mac. In a first run 4 of 6 requests of the server had an answer within 10 s, one after
10.3 s, and one had no answer after 30 s. After a restart of the device, 13 of 13 requests
had an answer, after 1.8 s to 16.8 s, median 2.3 s. Two or more gateways near one device
were not tested.

Compatibility: the protocol version is still 1. Devices need no change. Gateways and
servers of 0.1.0, 0.2.0 and 0.3.0 work together.

Programs that use the crates need changes. These changes break the build:

- `courier-core`, `sync::Consent` has the new field `wait`.
- `courier-gateway`: `NetRequest` has the new variant `Wait`, `Action` has the new variant
  `Cancel`, and `SavedName` has the new field `waits`. A program that leaves
  `Config::wait` at `false` never sees the new variants.
- `courier-device`: `Config` has the new field `adv_interval_idle_us`. Programs that create a
  `Config` need `..Config::default()`.
- `courier-zephyr`: `RsConfig` has the field `adv_interval_idle_us`, and `ABI_VERSION` is 3.
- `courier-server`: `Config` has the new field `wait`, and `Limits` has the new fields
  `waits_total` and `waits_per_prefix`. `Config::new` and `Limits::default` set them.

Added:

- A gateway that is online can wait for requests to devices near it. It holds one
  request open at `/.well-known/courier/wait`, and the server answers as soon as it has a
  request for one of these devices (specification, Section 6.8). The gateway then connects
  at once to a device that it received in the last 60 seconds (Section 4.6). In the
  simulator 40 requests with their answers took 0.2 s to 0.4 s, and without this function
  34 s to 853 s. The setting is `Config::wait`, in the server and in the gateway. It is off.
- `courier-net`: `Service::wait`, and `Shared::close_waits` for the stop of a server. A
  service without an own `wait` refuses such requests.
- Demo programs: server and gateway use the function. `courier-gateway --no-wait` switches
  it off.
- Device: the advertising interval without a waiting uplink is a setting,
  `Config::adv_interval_idle_us`, 100 ms to 10.24 s. The default is 1285 ms, as before. A
  device with a waiting uplink never uses a longer interval than this one.
- `courier-server`, the demo: `/put PATH cbor:HEX` and `/post PATH cbor:HEX` send CBOR.

## 0.2.0

Alpha software: no independent expert examined the cryptography.

Compatibility: the protocol version is still 1, and the format of the messages is the
same. Devices, gateways and servers of 0.1.0 and 0.2.0 work together.

Programs that use the crates need changes. These changes break the build:

- `courier-server`, trait `Store`: the new type `Tx` and the new functions `is_current`
  and `transact` have no default. The trait cannot be a `dyn Store` any more.
- `courier-net`, `server::Shared`: `with` and `tick` return the value and not a
  `Result`. `is_stopped` and the type `Stopped` do not exist any more. After a panic the
  server loads its state from the store and continues. The application keeps its own
  state, so it must stay usable after a panic in one of its functions.
- `courier-net`, `client::ClientConfig` is `#[non_exhaustive]`. Start with
  `ClientConfig::default()` and set the fields.
- `courier-device`, `Config` has the new field `recovery_after_401`. Add
  `..Config::default()`.
- `courier-core`, `consts::RECOVERY_AFTER_401_SILENCE` has the new name
  `RECOVERY_AFTER_401`.
- `courier-zephyr`, `RsConfig` has the field `recovery_after_401_h` in the first of the two
  reserved bytes. The size and the other positions are the same. The value 0 selects the
  default of 24 hours.

Added:

- Server: an application can write its effect in the transaction in which the library
  records the uplink and stores the response. Implement `TransactionalApplication` and
  give it to the server as `Transactional`. An `Application` of 0.1.0 works without a
  change.
- Server: `Application::admits`. An application without room for an uplink can refuse
  it before the server records it. The gateway keeps the uplink.
- Device: the time before a recovery is a setting of 1 to 24 hours, `T_401`
  (`Config::recovery_after_401`, `courier_rs_set_recovery_after_401()`). The default is
  24 hours, as before.
- Device: `courier_rs_bind2()` in the C interface makes a binding with a second
  credential of the server. The specification states what a reserve key gives after a
  loss and after a theft (Section 8.6).
- Gateway: option `--allow-private-for NAME`, and `ClientConfig::allow_private_for`. They
  permit a server in the own network without a change of the address filter for other
  names.

Corrected:

- Server: a stop between the record of an uplink and its response lost the uplink for
  the application. A `TransactionalApplication` does not have this gap.
- Device: after a recovery, uplinks under the lost context filled the queue. The device
  now ends them, and the application gets the result `Expired`.
- Server: a device that changed between two names of one server lost its new context
  set when it released the old binding.

Specification: Appendix E lists the changes of normative text. Issues D-32 and D-33 are
new and open.

Known limits: the limits of 0.1.0 still apply.
[Limits and known problems](https://github.com/courier-protocol/courier/blob/main/docs/limits.md)
has the complete list.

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
