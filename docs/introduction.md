# Introduction

A temperature sensor is in a cellar. It runs on a battery, so its maker chose
Bluetooth Low Energy, a radio standard that needs little energy. But this radio
has a short range, and it does not lead to the internet. The values are useful
only on a server. Therefore something near the sensor must carry them there.

## What people do today

Today this something is usually a phone with the app of the maker, or a small
box from the maker in the same building. This works while the whole chain
exists: the device, the box or app, and the server of one company. The parts fit
only each other.

This has two consequences. If the company switches its server off, the sensor
still measures, but no other server can take its values. The second consequence
appears when the box is out of range. Other computers with Bluetooth and an
internet connection can be nearby. They could carry the values, but the sensor
has no common way to ask them.

A second solution is to give the device its own internet connection, for example
with a mobile radio. Then it needs no carrier, but it needs more energy and
usually a contract for the connection.

## The idea

Courier is an open protocol that permits any nearby computer to carry the
messages. This computer is the *gateway*. It has a Bluetooth radio and, at least
sometimes, an internet connection. The sensor is the *device*, and the computer
that receives its values is the *server*.

```
+--------+   Bluetooth    +---------+     HTTPS      +--------+
| Device | <------------> | Gateway | <------------> | Server |
+--------+                +---------+                +--------+
    |                                                     |
    |<----------- encrypted from end to end ------------->|
```

If any computer may be a gateway, the owner of the sensor often does not know
who operates it. The gateway must therefore not be able to read or change a
message. For this reason the device encrypts each message for its server, and
the gateway has no key. It carries the message like a closed letter.

But a letter needs an address. The device stores the name of its server, for
example `iot.example.com`, and gives this name to the gateway. Thus one gateway
can serve devices of many servers, and it needs no account at any of them. There
is also no central service that must exist for all of them.

Because the gateway can be absent, the device keeps each message until the
server confirms it. The message can wait for hours. This is the disadvantage of
the idea. Courier suits measured values, settings and commands that can wait. It
does not suit a control loop or an alarm that must arrive in seconds.

The idea becomes useful when many people operate gateways, for example with an
app on their phones. This is not the case today. No such app and no public
network of gateways exist. **If you use Courier now, you must place a gateway of
your own within Bluetooth range of each device.** The protocol does not depend
on who owns the gateway, so other gateways can help later without a change of
the device.

## What exists today

Courier consists of a specification and an experimental implementation. The
implementation has these parts:

- a program for the gateway, which runs on Linux, for example on a Raspberry Pi
- a server for tests, which keeps its data only in memory
- software for devices with Zephyr, an open operating system for
  microcontrollers. It is in a repository of its own, the
  [Courier library for Zephyr](../../courier-zephyr/README.md). The code that
  installs a firmware update is in a third repository, the
  [Dovecave SDK](../../dovecave-zephyr-sdk/README.md).

Only the specification is public at present. The
[state of the project](../README.md#status) says what this means for your copy.

On 2026-12-25 these parts worked over real Bluetooth. The device was a Nordic
Thingy:53, the gateway a Raspberry Pi 3B, and the server was on the public
internet. Messages, commands and a firmware update passed through this chain.

This is one device and one gateway, not a proof for a product. No cryptographer
reviewed the protocol or the code. The format of the messages can still change.
**Do not protect real data with Courier today.** The page
[Limits and known problems](limits.md) lists what was tested and what was not.

A server for a product does not exist. You must write it yourself, on the basis
of a library in this repository. [Build a server](server.md) shows what the
library does and what remains for you.

Before you start a program, it helps to know what it will do. The next page
follows one value of the sensor in the cellar:
[The journey of a message](journey.md).
