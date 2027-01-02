# Limits and known problems

State: 2026-12-25.

The pages before this one describe how Courier should work. For a decision you
also need to know how much of this has been seen in reality. Most tests run in a
simulation. It uses the real code, but it does not have the timing and the
interference of a real radio. It includes a loss of power while the device
stores messages, but not while it writes a new image.

## What ran where

One chain was tested over real Bluetooth. The device was a Thingy:53 (nRF5340)
with the nRF Connect SDK 3.3.0 and MCUboot. The gateway was a Raspberry Pi 3B
with Raspbian 11, and the server was public.

| Function | Simulation | Thingy:53 | nRF54L15 |
|----------|------------|-----------|----------|
| Values from the device to the server | Yes | Yes | Not tested |
| Commands from the server | Yes | Yes | Not tested |
| Signed firmware update | Yes | Yes | Not tested |
| Return to the old image | Yes | Yes | Not tested |
| Crash reports with a complete trace | Yes, on an emulated processor | Yes | Not tested |
| Log lines | Yes | Yes | Not tested |
| Loss of power during a firmware update | Not tested | Not tested | Not tested |

The images for the nRF54L15 build, but nobody ran them on this chip.

A *trace* is the list of functions that were active at a crash. On the Thingy:53
some kinds of a crash gave less than this. A restart by the watchdog has no
trace, and a trace ends after 16 addresses.
[Diagnostics](https://github.com/dovecave-io/dovecave-zephyr-sdk/blob/main/docs/diagnostics.md) has the results for
each kind.

Nobody has measured how many devices one gateway can serve, or how Courier
behaves with many other Bluetooth devices nearby. The use of energy was not
measured either.

## Energy

For a device with a battery, the missing measurement is an important gap. Without
it, nobody can tell you how long a battery lasts. But you know how often the
device uses its radio, and you can start an estimate for your chip with these
values.

A device repeats its advertisement all the time, also when it has nothing to
send:

| Condition | Time between two advertisements |
|-----------|---------------------------------|
| No message waits | 1285 ms |
| A message waits, first minute | 152.5 ms |
| A message waits, up to 10 minutes | 417.5 ms |
| A message waits, after 10 minutes | 1022.5 ms |

A device without a gateway thus uses more energy when a message waits. The fast
rates end after 10 minutes. After that the device continues with 1022.5 ms until a
gateway takes the message.

This also applies to a device that has nothing to send. If it has had no answer
for 24 hours, it sends a short message of its own. The server needs this message
to follow the identifier, which changes every 15 minutes. Without it, the server
would no longer recognize the device in the reports of the gateways and could not
send it a request. An idle device thus uses the fast rates for up to 10 minutes
per day and needs one connection per day.

A connection lasts at most 30 seconds, or 120 seconds with a firmware transfer.

The time without a waiting message is an option: `Config::adv_interval_idle_us` of
`courier-device`, and `CONFIG_COURIER_ADV_INTERVAL_IDLE_US` of the Zephyr library. With
a shorter time a gateway hears the device earlier, and a request arrives earlier. The
radio then sends more often and needs more energy. A device with a waiting message
never advertises more rarely than without one. The other times are fixed.

The library has no function that stops the advertisement between two measurements. The library
does not request parameters for the connection. The settings of Zephyr and of the
gateway decide on them.

The calculations of a key exchange need energy too, and each write into the flash
memory does. The device writes when it stores a message, reserves numbers for its
encryption and deletes the message. Nobody has measured how many erase cycles
this causes, so the project cannot say how long the memory lasts. Measure both
with your own device before you select a battery or promise a lifetime.

## Chips and memory

The device software is for Arm processors with one of these cores: Cortex-M4, M7,
M33, M35P or M55. Only the Cortex-M33 was used in tests: in the nRF5340 over real
Bluetooth, and in an emulator without a radio. The build also has a setting for
the Cortex-M4, which is in the nRF52 family, but no test of the library uses it.

The memory decides next. These rounded values come
from the builds for the nRF54L15:

| Sample | Flash | RAM |
|--------|-------|-----|
| `hello`, with console and log | 350 KB | 85 KB |
| `fw_update`, with console and log | 410 KB | 95 KB |
| `fw_update`, field variant without console and log | 350 KB | 85 KB |

The bootloader is not included. It needs about 40 KB flash in addition, and for an
update the flash needs room for two images.

The values contain Zephyr with its Bluetooth software. The largest known part of
the RAM is the stack of the Courier thread with 28 KB, or 32 KB with the firmware
update. The key exchange needs it. A chip with 64 KB RAM is thus too small for the
samples.

## Bluetooth for other purposes

Courier uses the Bluetooth of the device as if it were alone there. The library
configures one connection and takes an incoming connection as the one of a
gateway. It also starts and stops the advertisement itself. If your application
needs its own service for a phone at the same time, the two disturb each other.
The library has no function that coordinates them, and nobody tested such an
application.

## When gateways are rare

The device keeps at most 8 messages, and each one for at most 72 hours. The
application can shorten the time, but it cannot increase either limit. A sensor
that sees a gateway once per week therefore loses values, if its application
gives each value to Courier at once.

When the queue is full, the send function returns an error, and Courier does not
delete an older message. When a message expires, the application gets the result
`-ETIMEDOUT`. The application must thus keep the values itself:

- Collect several values in one message. A message has about 500 bytes for the
  path and the content.
- Keep a value in the memory of the application until its message has an answer.
- Send it again when the message expires. The server can then get a value twice,
  so give each value a number.

There is one gap. After a restart of the device, the application does not get the
results of older messages. The sample
[telemetry](https://github.com/courier-protocol/courier-zephyr/blob/main/samples/telemetry/README.md) shows the first
point, but it keeps its values only in the RAM.

## Known problems

### The Bluetooth chip of the Raspberry Pi 3B can stop

This can happen when a connection breaks off during a transfer. The gateway does
not repair it. [Run a gateway](gateway.md#when-something-goes-wrong) shows how
you recognize it and what helped.

### A write to address 0 causes no crash on the nRF5340

Many programs find a wrong pointer only because such a write stops them. On this
chip the program continues, so no crash report shows the error. The cause is not
known.

### A library has an open security advisory

The crate `crypto-bigint` 0.5.5 has the advisory RUSTSEC-2026-0387: the time of
some calculations can depend on secret values. The library for the key exchange
prevents an update.
[`ARCHITECTURE.md`](../ARCHITECTURE.md#42-defects-found-in-dependencies) has the
details.

## What is missing

These parts do not exist, and no date exists for any of them:

- an app that makes a phone a gateway
- a server program for a product. The test server forgets everything at a
  restart. [Build a server](server.md) describes the library for your own.
- storage in the gateway that survives a restart
- a tool with which an owner moves a device to a new server when the old server
  is gone. The protocol describes this case.
- a function in the library that sets a device back to its factory state
- protected storage for the keys in the device
- the return to an old image after its successor confirmed itself
- a cryptographic review. No condition or plan for it is published.

Some registrations are also open. The Bluetooth organization has not assigned
the final number of the service. The specification is a draft, so a later
version can be incompatible with this one.

## Numbers

These values help you to estimate whether your application fits. The first group
comes from the [parameters of the specification](../spec.md#9-parameters) and is
designed, not measured.

| Subject | Value |
|---------|-------|
| Lifetime of a message in the device | 72 hours, or less if the application says so |
| Storage of a message in a gateway | 24 hours |
| Pause of a gateway before the next connection to the same device | 60 seconds |
| Open requests of a server for one device | 4 |
| Largest firmware image | 1 MiB |
| Connections with a firmware transfer | 4 per hour, each at most 120 seconds |

The second group belongs to the library for Zephyr:

| Subject | Value |
|---------|-------|
| Messages that wait in the device | 8 |
| Path and content of one message together | About 500 bytes |

Only one value was measured over real Bluetooth: a firmware transfer at about 2
KB per second.

## Report a result or a problem

If you find a result that this page does not have, report it with the board, the
gateway and the distance. The public repository is
[on GitHub](https://github.com/courier-protocol/courier).

Do not write the details of a security problem into a public issue. Follow the
[security policy](https://github.com/courier-protocol/.github/blob/main/SECURITY.md).
It explains how to send a private report.
