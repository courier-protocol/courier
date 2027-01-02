# The journey of a message

The sensor in the cellar measures 21.5 degrees and has to tell its server
`iot.example.com`. At this moment no gateway is connected to it. A Courier device
has no fixed gateway. It uses the one that is near, and there can be none. The
journey therefore starts with waiting.

## The device calls for a gateway

First the device stores the message in memory that keeps its content without
power. From now on a restart or an empty battery does not delete it. Before the
message leaves the device, the device encrypts it for its server.

Then the device calls. A Bluetooth device does this with an *advertisement*, a
short radio signal that it repeats. The advertisement of Courier says three
things: a message is waiting, a short code for the server, and an identifier.
The identifier changes every 15 minutes. A stranger thus cannot follow the
device for a long time, but its server can calculate which device it belongs to.

## The gateway finds the server

A gateway hears the advertisement and connects. The short code is not sufficient
as an address, so the device now sends the complete name of its server. After
that it sends the encrypted message.

A device could name any host, also one that knows nothing about Courier. An
attacker could then use gateways to send unwanted data to others. Therefore the
gateway first checks the host. It opens an HTTPS connection, checks the
certificate of the host for this name, and asks whether the host is a Courier
server. Only after a correct answer does it send the message.

## The server answers

The server decrypts the message. In this step it also learns whether the message
is from this device and unchanged, because only the device has the necessary
key. It gives the value to its application and encrypts an answer.

The answer travels back over the same gateway, if the gateway is still connected
to the device. The device decrypts it, and only now deletes the message. A
statement of the gateway is not sufficient for this, because a gateway could
claim a delivery that never took place.

## When something is missing on the way

This rule, that only the answer of the server ends a message, also solves the
cases in which the journey fails.

In the first case no gateway is near. Then the message waits. New messages join
it, up to 8 in the present software for devices. After 72 hours without an answer
a message expires, and the software tells this to the application of the device.
You cannot increase these two limits. If gateways come less often than every
three days, the application must keep its values itself.
[Limits](limits.md#when-gateways-are-rare) describes how.

In the second case a gateway comes, but it has no internet connection. It still
takes the message and keeps it for up to 24 hours. When it is online again, it
sends the message to the server. In the time between, the gateway or the device
can have moved. If they are no longer near each other, the answer cannot reach
the device yet.

In the third case the message or the answer is lost. The device cannot know
which of the two happened. Therefore it offers the same encrypted message again.
The first pause is about 1 minute, then 4 and 16 minutes, and then about one
hour. Another gateway can take the repetition.

With repetitions the server can receive the same value twice. The server
recognizes the copy. It does not execute it again, but returns the stored
answer. In this way an answer that an offline gateway could not deliver also
reaches the device later.

One uncertainty stays. When a message expires in the device, the server can
still have received it, and only the answer was lost.

## Where the keys come from

The description until now assumed that the device and the server already have
common keys. They create them together before the first message, in a *key
exchange*.

For this, each side has a pair of keys: a private key, which never leaves its
owner, and a public key. The public key together with a name is the
*credential*. Before the first contact, the server gets the credential of the
device, and the device gets the credential of its server.
[First device](first-device.md) shows how.

The messages of the key exchange take the same way over gateways. Each side
proves that it has the private key for its credential. A gateway that pretends
to be the server fails at this point, because it does not have the private key.
The exchange needs two messages of the device and two answers. With gateways
that are offline it can therefore take several contacts.

## Why the gateway needs no trust

This shows what a gateway receives: encrypted messages, the name of a server,
and an identifier that soon changes. It has no key. The device and the server
also do not believe a gateway when it says that a message arrived.

A dishonest gateway can therefore throw messages away or hold them back. The
device then offers them to the next gateway. The gateway cannot open them,
change them or invent new ones. What it can still observe is on the page
[Security](security.md).

## When the server wants something

Sometimes the server starts, for example to set a new measuring interval. It
cannot call the device, because it does not know where the device is. So it also
waits.

A gateway reports to the server which identifiers it hears. The server
recognizes its device and gives the waiting request to this gateway. The gateway
connects, the device executes the request once and answers. As before, only the
encrypted answer ends the request.

The report of the gateway can be false. Then the server gives an encrypted copy
of the request to a gateway that cannot deliver it. The copy is useless there,
and the server still offers the request to other gateways. The report thus helps
to find a way, but no decision about security depends on it.

Here a delay can do harm. Think of a request to open a lock that a gateway
delivers only in the night. The device has no trusted clock to detect this. It
therefore sends the server a random value first, and the server must repeat the
request with this value. The device accepts it only for a limited time, for
example 30 seconds. The developer of the device selects this time for each kind
of request.

## How long it takes

With an online gateway nearby, message and answer need one connection. After a
connection the same gateway waits for 60 seconds before it connects to the
device again, because each connection costs energy. An exception is a new
request that the gateway received from the server in this time.

A request of the server reaches a device in some seconds if a gateway near it waits
for such requests. The gateway then holds a connection to the server open, and the
server answers as soon as it has a request. Server and gateway must both support this.

Otherwise a request of the server waits for the next report of a gateway. The server
decides how often a gateway reports the same identifier. The library has a
default of 15 minutes, and the test server uses 60 seconds.

Without a gateway there is no upper limit. The protocol does not know when the
next gateway comes.

The specification describes the same journey with all bytes and timers:
[connection](../spec.md#4-ble-transport),
[messages](../spec.md#5-end-to-end-messages) and
[gateway and server](../spec.md#6-gateway-and-server-interface).

You can watch this journey on your computer now: [First run](first-run.md).
