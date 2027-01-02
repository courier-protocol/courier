# Build a server

The gateway carries the messages to a server that the device names. Until now
this was the test server, which prints each message and forgets everything at a
restart. A product needs a server that gives the values to its application and
keeps its data.

This server does not exist as a finished program. There is a library in Rust,
`crates/courier-server`, and an HTTPS part for it in `crates/courier-net`. They
do the work of the protocol. You write the application around them. The test
server in `crates/courier-demo/src/server.rs` is a complete example with about
200 lines, so read it together with this page.

There is no library for another language. If your application is not in Rust, you
can write a small Rust program that passes the values on to it. The library is
experimental and not reviewed, like the rest of Courier.

## How a value reaches your application

The library calls your code when a message arrives. For this you write a type
with the trait `Application`, which is an interface in Rust. It has two functions
that you must supply:

| Function | When the library calls it |
|----------|---------------------------|
| `uplink` | A message of a device arrived. You get the device, the path and the content, and you return the answer. |
| `downlink_done` | A request to a device ended, with the answer of the device or without one |

A small application has this form. The function `save` stands for your own
storage:

```rust
use courier_core::{coap::CODE_CHANGED, Instant};
use courier_server::{AppResponse, Application, DownlinkResult, RequestHandle, UplinkRequest};

struct Values;

impl Application for Values {
    fn uplink(&mut self, _now: Instant, message: UplinkRequest<'_>) -> AppResponse {
        save(message.device, message.body.payload());
        AppResponse { code: CODE_CHANGED, body: Vec::new() }
    }

    fn downlink_done(&mut self, _now: Instant, request: RequestHandle, result: DownlinkResult<'_>) {
        // The answer of the device to a request that you sent.
    }
}
```

`CODE_CHANGED` is the code 2.04, a success without content. The comments in the
source describe the other types and functions. Rust makes a reference with
links from them:

```
cargo doc -p courier-server --no-deps --open
```

The library has already decrypted the message and checked its sender. It calls
`uplink` once for each message, also if gateways deliver several copies.

Store the value before you return the answer. The device deletes its message when
it gets this answer, so the value then exists only on your side. If the storage
takes more than about 2 seconds, write the function `uplink_or_later` in
addition. It can return `Later` in place of an answer. Your program then calls
`respond` when the value is stored.

One case needs attention. The library first records that a message arrived, then
it calls `uplink`, and at last it stores the answer. This order prevents that you
get a message twice. But if the server stops between the record and the stored
answer, the library does not call `uplink` for this message again. The device
gets no answer, and its message expires. If the server stops before or after this
short time, nothing is lost.

You have the value only if your function had stored it before the stop. The device
cannot know this. For important values, let the device send the value again after
its message expired. Give each value a number, so that you recognize the second
copy.

If your program keeps its values in the same database as the library, it can avoid
this case. Implement `TransactionalApplication` in place of `Application`, and give
it to the server as `Transactional(app)`. Its function `uplink_in` gets the open
transaction. Your value, the record of the message and the answer are then stored
together or not at all. If the storage fails, the library calls `uplink_in` again
for the next copy. So write all effects through the transaction. For work outside of
it, use `uplink_done`, which the library calls after the transaction is stored.

## Requests and devices

Your application calls the library for the other direction:

| Function of `Server` | Effect |
|----------------------|--------|
| `add_device` | Accepts a device by its credential. `provision.py` prints it and writes it to a file. |
| `remove_device` | Refuses a device from now on, for example a stolen one |
| `send_request` | Sends a request. The result comes later in `downlink_done`. |
| `device_status` | Shows whether common keys exist and how many requests are open |

At most 4 requests per device can be open. The first one is possible after the
first message of the device.

You give the library its settings in the structure `Config`. Its field
`sighting_interval_s` decides how often a gateway reports a device. A small value
makes requests faster, but it causes more traffic. The library uses 900 seconds
and the test server 60.

With the field `wait` the server offers that a gateway waits. Such a gateway holds one
request open, and a request for a device near it leaves the server at once. The test
server uses it. The library has it switched off, because each waiting gateway keeps one
connection open. `limits.waits_total` and `limits.waits_per_prefix` bound their number.
With a server of your own, give `Server::take_answers` a place after each call, or use
`courier-net`, which does this.

## What the server needs on the internet

A gateway finds the server by the name that the device sends. This name has no
port, so each gateway connects to TCP port 443. The option `--resolve` with
another port exists only in the gateway for tests.

The server therefore needs these things:

- a name in DNS that stays the same during the life of the devices
- a certificate for this name from a public authority
- TCP port 443 with TLS 1.3

`courier-net` also limits the number of connections for each source address. If a
reverse proxy is in front of it, all connections come from the address of the
proxy. The limits then apply to all gateways together, so set them again in the
proxy.

## What the server must keep

The library writes each change through an interface with the name `Store`. The
repository contains only `MemoryStore`, which loses everything at a restart. For
a product you write a `Store` for your database. One table with a key and a value
is sufficient. The database must apply all steps of a change or none, and report
success only when the data is permanent.

The table contains the common keys of all devices. Protect it like a private key.
The private key of the server itself is not in this table. You load it from a
place of your own and give it to the library at the start.

After a restart, open the server with `Server::open`. The devices continue with
their keys and do not notice the restart. A test in the simulation covers this.

**Use `Server::open` only with the newest state of the database, never with a
backup.** With an old state, the server could encrypt two messages with the same
key and the same number, and this breaks the encryption. For a backup there is
the function `Server::open_backup`.

## When the server loses its data

What the devices need then depends on what is lost:

| What is lost | What happens |
|--------------|--------------|
| Nothing, only a restart | The devices continue |
| The newest state, but a backup exists | Open the backup with `Server::open_backup`. It keeps the list of the devices and deletes the old common keys. Each device makes new keys by itself. |
| The database. The private key of the server and a list of the credentials still exist. | Add the devices again with `add_device`. Each device makes new keys by itself. |
| The private key of the server. The database still exists. | The server gives each device a new credential, see below |
| The private key and the database | The devices accept no other server, so no new key exchange is possible |

In the second and third row, a device starts the new key exchange when it has had
no answer for at least 24 hours. Messages that it encrypted with the old keys do
not arrive. They expire after 72 hours.

In the fourth row, the server still has the common keys. It can therefore send a
message that each device believes. With `set_home_record` it sends a new
credential. The device stores it and starts a new key exchange. The test server
has no command for this function.

In the last row, no such message is possible. The protocol then leaves only the
[local claim](../spec.md#87-local-claim). A person must go to each device with a
code from its production. No tool for this step exists.

Therefore keep a copy of the private key of the server in a safe place. Keep the
list of the credentials outside the database too.

A home record can also name a second credential, the reserve key. Keep its private
key offline. After the loss of the first key, the devices that have this record
accept the reserve key without a visit. After a theft of the first key, the reserve
helps less: the devices accept both keys until they get a record without the stolen
one, and the thief can be faster ([Section 8.6](../spec.md#86-change-of-server)).

## When the name of the server changes

The device stores the name of its server, but this name is not permanent. While
the old server still works, it can send the device the name and the credential
of a new one. This is the same function `set_home_record`. The device makes keys
with the new server and leaves the old one only after this is successful. If it
does not reach the new server in 14 days, it keeps the old one.

Your company can therefore change its domain, but both names must work for some
time. This move was tested in the simulation only. If you lose the old name
before the devices moved, only the local claim is left.

Messages and requests are small. The next page shows how the same server sends
something large, a new firmware: [Firmware update](firmware-update.md).
