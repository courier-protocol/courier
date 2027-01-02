# First run on a computer

You need no Bluetooth and no board to see a message travel. The test gateway can
contain a *virtual device*. This is the real device code, but it gives its data
to the gateway inside the program and not over a radio. The connection between
gateway and server is real HTTPS, on your computer only.

## Before you start

The programs are written in Rust. You build them from this repository, so you
need these tools:

- Rust 1.89 or later
- a C compiler
- libclang, because one library contains C code
- on Linux also `pkg-config` and the development files of D-Bus (`libdbus-1-dev`
  on Debian), for the Bluetooth part of the gateway

The programs are in the directory `crates/`.

This run was tested on macOS. It uses no Bluetooth, so the computer needs no
adapter. Nobody tested it on Windows.

## Start the server and the gateway

The device and the server must know each other before their first contact. In a
test, one program creates the keys of both sides.

1. Open a terminal in the directory of the repository.
2. Create the keys:

   ```
   cargo run -p courier-demo --bin courier-setup
   ```

   The first build downloads libraries and can take some minutes. Then the
   program prints one line:

   ```
   keys and certificates for iot.example.com: target/demo
   ```

3. Start the server:

   ```
   cargo run -p courier-demo --bin courier-server
   ```

   It prints its public credential and its address:

   ```
   credential a2026f696f742e6578616d706c652e636f6d08a1...
   iot.example.com on https://127.0.0.1:8443
   ```

The name `iot.example.com` is an example and leads to no computer of yours. The
gateway therefore needs some options. `--resolve` tells it where to find this
name. `--ca` makes it accept the test certificate of the server.
`--allow-private` permits an address that is not on the public internet, which
the gateway otherwise refuses.

4. Open a second terminal in the same directory.
5. Start the gateway with the virtual device:

   ```
   cargo run -p courier-demo --bin courier-gateway -- --ca target/demo/ca.pem \
       --resolve iot.example.com=127.0.0.1:8443 --allow-private \
       --virtual-device target/demo
   ```

## What you see

The device creates a new message every 15 seconds. The first one starts the key
exchange, and `ContextActive` shows that both sides have common keys:

```
INFO courier_demo::gateway: online
device: uplink reading 1
device: ContextActive
device: response got reading 1
```

`uplink` is the word of the specification for a message from the device to the
server, and `response` is the answer. At the same time the server prints the
value. The number is the identifier in the credential of the device, and it is
different in your run:

```
uplink from 3311b70a35f140c3: reading 1
```

After some messages the device continues to create values, but no answer comes.
This is not an error. The gateway waits for 60 seconds after a connection, and
the messages collect in the device. With the next connection all of them arrive
together.

Now send something in the other direction.

6. Type `hello device` in the terminal of the server and press Enter.

   The server prints `downlink ...: queued`. A `downlink` is a request from the
   server to the device. The gateway waits for such requests and brings it to the
   device after some seconds. Then the gateway terminal shows `device: request hello device`, and the
   server shows `response 2.04`. This number is the code for success.

7. Press Ctrl-C in both terminals to end the programs.

## If you start again

The keys are now in `target/demo`, so omit step 2. `courier-setup` does not
replace existing files and ends with `File exists`.

Always start both programs again. The server keeps the common keys only in
memory, and the virtual device does the same. If only one of them forgets the
keys, the two do not understand each other.

## Watch a message wait

In this run the gateway was always near and online. The other case, a gateway
without internet, takes hours in reality. For this case a simulator exists. It
runs the code of device, gateway and server with a simulated clock:

```
cargo run -p courier-sim --example simulate
```

After the build, the output comes at once:

```
  0 h 00 min  The device agreed on keys with its server.
                server received ["temperature 21.5"]
  3 h 16 min  A phone without Internet access took the second uplink.
                server received ["temperature 21.5"]
  7 h 17 min  The phone is online.
                server received ["temperature 21.5", "temperature 23.0"]
```

The second value waited for four hours in the gateway. The simulation calls this
gateway a phone. A real app for a phone does not exist.

So far the device was a part of a program. The next step is a device that has
its own operating system and creates its own keys:
[First device](first-device.md).
