# Courier documentation

These pages explain Courier to an engineer who sees it for the first time. The
nine pages below build on each other. Each one explains a term before it uses
it. Therefore the order below is also the order in which to read them.

1. [Introduction](introduction.md): the problem, the idea and the present state
2. [The journey of a message](journey.md): from the device to the server and
   back, with and without a gateway nearby
3. [First run on a computer](first-run.md): server, gateway and device as
   programs, without hardware
4. [First device](first-device.md): a Zephyr device, its keys and its first
   message
5. [Run a gateway](gateway.md): what it needs, how to install it, how to watch
   it
6. [Build a server](server.md): how your application gets the values, and what
   the server must not lose
7. [Firmware update](firmware-update.md): the path of a new image, and the way
   back when it fails
8. [Security](security.md): what the protection covers and what it does not
9. [Limits and known problems](limits.md): what was tested, what is missing,
   what goes wrong

If you want only an impression, read the introduction and do the first run. If
you must decide whether Courier suits a product, read the pages 6, 8 and 9 too.

The programs are in the directory `crates/`. The software for devices, the
Courier library for Zephyr, is a second repository and has no public address yet.
Without it you can do the [first run](first-run.md), but not the steps that need
the library.

## Reference

The reference documents have the details that the pages above leave out. They
expect that you know Bluetooth, Zephyr or cryptography, depending on the
subject. The [glossary](glossary.md) explains the terms that they use most.

| Document | Content |
|----------|---------|
| [`spec.md`](../spec.md) | The protocol, byte by byte. In a case of doubt it decides. |
| [`ARCHITECTURE.md`](../ARCHITECTURE.md) | The Rust implementation: crates, interfaces, known gaps |
| [`issues.md`](../issues.md) | Open issues of the specification, in section R |
| [`zephyr.md`](zephyr.md) | Design of the Zephyr device software, a record of 2026-12-23. Its paths name files that are now in other repositories. Where its state differs from the pages above, the pages above are correct. |
| [Courier library for Zephyr](../../courier-zephyr/README.md) | Guides, samples and interface for the device. No public address yet. |
| [Dovecave SDK](../../dovecave-zephyr-sdk/README.md) | Firmware update with MCUboot, crash reports and the connection to the server Dovecave, on top of the library. No public address yet. |

The library and the SDK are repositories of their own. If you have copies of
them, put all repositories into the same directory. Then the links work:

```
courier-ws/
  courier/               this repository
  courier-zephyr/        the library
  dovecave-zephyr-sdk/   the SDK, for updates and crash reports
```
