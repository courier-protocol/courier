# Security

The gateway belongs to a stranger, the radio is open to all, and the device is
possibly in a public place. This page says what Courier protects under these
conditions. The most important statement comes first, because it limits all
others.

**No cryptographer reviewed Courier.** The statements below describe the design.
Nobody independent has confirmed that the design and the code achieve it. Do not
protect real data with it.

## What the protection consists of

Courier uses published standards where they exist. OSCORE encrypts the messages,
and EDHOC does the key exchange. Both are standards of the IETF, the
organization that also publishes the standards of the internet.

These standards assume a connection on which each message arrives once and soon.
With gateways this is not so: a message can arrive late, twice or not at all.
Courier therefore adds three mechanisms that no standard contains:

- separate keys for each request, so that a gateway cannot connect the messages
  of one device
- a store for answers, so that a repetition gets the first answer again
- a rule that a damaged message does not end a key exchange

These three parts need the review most of all. The specification lists them in
[section 2.3](../spec.md#23-reused-and-new-parts).

## What an attacker can do

An attacker with a gateway or a radio is the normal case for which Courier was
made:

| Attempt | Result |
|---------|--------|
| Read or change a message | Not possible without the keys |
| Send a message in the name of the device or the server | Not possible without the keys |
| Send an old message again | The receiver does not execute it again |
| Claim that a message arrived | Without effect, because only the encrypted answer counts |
| Throw messages away | Possible. The device tries other gateways. |
| Hold a request back | Possible. The application of the device can limit the age of a request. |
| Stay near a device and occupy it | Possible, see below |

The last case has no solution in the protocol. A dishonest gateway can stay near
the device, take each message and deliver none. If no honest gateway gets a
contact, the device stays without connection. Courier protects the content, but
it does not guarantee the delivery.

## What a gateway still sees

Encryption hides the content, not the event. A gateway sees the name of the
server, the length and the time of a message, and that a device is near.

If a server has only a few devices, its name alone says much about them. The
identifier of a device changes every 15 minutes, but there are exceptions.
During a key exchange it can stay the same for up to 72 hours. A gateway that
carries a request for later delivery can recognize the device for up to 24
hours. The [specification](../spec.md#89-privacy-considerations) lists all cases.

At present there is one limit more. The final format of the advertisement needs
a number from the Bluetooth organization, which is not assigned. The software
therefore uses a temporary format with a shorter identifier of 6 bytes in place
of 8. This makes the privacy of a device weaker. A gateway that carries a request
for later delivery gets a value that is calculated from the identifier. With a
large but possible effort it can find the short identifier behind it. The content
of the messages has the same protection as before, and the server still recognizes
its devices. For a test this is not important, but the specification forbids the
format in a product.

## When somebody has the device

All of this assumes that the keys stay secret. In the present software for
Zephyr, they are in the flash memory without encryption. A person who can read
this memory can copy the device.

The samples also have an open console for tests. A person at this console can
connect a new device to a wrong server. The sample for firmware updates of the
Dovecave SDK has a variant that removes the console and locks the access for a debugger. This lock
was not tested on hardware.
[Security of the library](https://github.com/courier-protocol/courier-zephyr/blob/main/docs/security.md) has the details
for the device.

A copied device endangers only itself, because each device has its own key. It
is different with the server:

| Stolen key | Consequence |
|------------|-------------|
| Private key of a device | The thief can act as this one device. Remove its credential from the server. |
| Common keys of one device | The thief can read and forge its messages until the next key exchange. The device starts one by itself every 30 days, and the server can request one earlier. |
| Private key of the server | The thief can act as the server for all its devices, until each device has a new credential of the server. |
| Author key | The thief can sign a manifest. MCUboot still needs the boot key. |
| Boot key | The thief can make an image that MCUboot starts. Over a gateway this is not sufficient, because Courier still needs the author key. With a cable at the device it can be. |
| Author key and boot key | The thief can make a complete release. Only the server can still stop it, because each offer comes from the server. |

The exchange after 30 days is part of the software. It was tested in the
simulation only.

You can replace a stolen author key with an update. The next image then contains
another key. The boot key is different: its public part is in the bootloader, and
an update does not change the bootloader.

The private key of the server needs the best protection, because one key concerns
all devices. After a theft, the server must send each device a new credential.
The library has a function for this, and the message goes through the common keys
that the server still has. Until a device has received it, the thief can also act
as its server. If the server no longer has the common keys, only a person at the
device can help, and no tool for that exists.
[Build a server](server.md#when-the-server-loses-its-data) has the details.

## What you must do yourself

Some tasks stay with the operator and the maker of a device:

- Take the credential of a device from a source that you trust. The server
  accepts each credential that you enter.
- Select a short permitted age for each request that has an effect in the world.
- Keep the author key and the boot key separate from the server.
- Create your own keys and identifiers. The values in the samples are public.

Security is only one part of the decision for or against Courier. The other part
is what worked in a test and what is missing: [Limits and known problems](limits.md).
