# First device

In the first run, one program created the keys of both sides. A real device
creates its own key, so that its private key never leaves it. This changes one
step: the device and the server must now exchange their credentials. The rest
stays as you know it.

This page uses the [Courier library for Zephyr](https://github.com/courier-protocol/courier-zephyr).
The library is a second repository.

The library adds Courier to an application for the operating system Zephyr. For an
application, sending a message then looks like this:

```c
courier_client_start(NULL);
courier_client_wait_ready(K_FOREVER);
courier_client_send_text("hello", "hello 0", on_result, NULL);
```

The second line waits until the key exchange is complete. The third line sends
the text `hello 0`. Its first argument, `hello`, is the *path*. A path is a name
that tells the server what the message is about, for example `temp` for a
temperature. The function `on_result` gets the answer of the server.

## Try it without a board

Zephyr can build an application as a Linux program. The library uses this to run its
samples with a real server, a real gateway and a simulated Bluetooth radio, all
in one Docker container. Do this step first, also if you have a board. If it
works, your tools are complete, and a later error is on the side of the
hardware.

Create a directory with the name `courier-ws`, and put the copies of both
repositories into it as `courier` and `courier-zephyr`. Then follow the
[quick start of the library](https://github.com/courier-protocol/courier-zephyr#quick-start).
It loads Zephyr into the same directory, and its last step is the command
`courier-zephyr/scripts/demo.sh hello`. At the end the server prints
`uplink from ... to /hello: hello 0`, and the device prints
`hello 0: received by the server`.

End the demo with Ctrl-C. The container continues to run, and the next part uses
its tools.

## Which board

At present no board gives you a result that is certain, for one of two reasons:

| Board | What helps you | What is missing |
|-------|----------------|-----------------|
| nRF54L15 DK | The samples have a configuration for it, and they build | Nobody ran them on this board |
| Thingy:53 (nRF5340) | The source of the sample `dovecave` of the Dovecave SDK ran on it over real Bluetooth | This sample speaks to the server Dovecave, not to the server of this guide. The other samples have no configuration for the board. |

The simulation is thus the only way with a result that you can predict. If you
want to work with a radio now, take the nRF54L15 DK. It needs the least work,
because you can flash a sample without a change. But expect problems that nobody
has seen yet, and use the simulation to compare.

With a Thingy:53 you can copy the configuration from the directory `boards` of
the sample `dovecave` of the [Dovecave SDK](https://github.com/dovecave-io/dovecave-zephyr-sdk). With a board of your own, you write it first. The library
shows
[which files this needs](https://github.com/courier-protocol/courier-zephyr/blob/main/docs/getting-started.md#another-board).
Then continue here. Only steps 5 to 7 are different for each board.

The steps come from the guides of the library and of the gateway. Nobody did them in
this order with an nRF54L15 DK.

## Prepare the server and the gateway

The board is not part of your computer, and possibly the gateway is not either.
The server must therefore accept connections from the network.

1. Open a terminal in the directory `courier-ws/courier`. Create the keys of the
   server, if `target/demo` does not exist yet:

   ```
   cargo run -p courier-demo --bin courier-setup
   ```

2. Start the server for the local network:

   ```
   cargo run -p courier-demo --bin courier-server -- --listen 0.0.0.0:8443
   ```

3. Copy the hexadecimal digits from the line `credential ...` of its output. The
   device needs them in step 9.

4. Start a gateway in a second terminal. Replace `192.0.2.10` with the address of
   the computer that runs the server:

   ```
   cargo run -p courier-demo --bin courier-gateway -- --ca target/demo/ca.pem \
       --resolve iot.example.com=192.0.2.10:8443 --allow-private
   ```

   Without `--virtual-device` the program uses the radio. It prints
   `scan started` and then `online`.

Use a Linux computer with a Bluetooth adapter and BlueZ, the Bluetooth software
of Linux, for the gateway. The program also builds on macOS, but nobody tested it
there with a radio. For Windows there is no test at all.

If the gateway is on another computer, that computer needs its own copy of the
repository or the installed program. From `target/demo` copy only the file
`ca.pem` to it, because other files there contain private keys. The page
[Run a gateway](gateway.md) shows the installation on a Raspberry Pi.

## Build and flash

The commands in this part are for the nRF54L15 DK. Do them in a third terminal in
the directory `courier-ws`.

5. Build the sample `hello` in the container of the quick start, and copy the
   result out of it:

   ```
   docker exec courier-zephyr /courier-ws/courier-zephyr/scripts/build-sample.sh hello nrf54l15
   docker cp courier-zephyr:/cache/build/hello-nrf54l15/zephyr/zephyr.hex hello.hex
   ```

   If Docker does not find a running container, start it again with
   `courier-zephyr/scripts/container.sh`.

6. Write the image to the board. `nrfutil` is
   [a tool of Nordic](https://docs.nordicsemi.com/bundle/nrfutil/page/README.html).
   It needs its command `device`, which `nrfutil install device` adds:

   ```
   nrfutil device program --firmware hello.hex
   nrfutil device reset
   ```

7. Open the console of the device with a terminal program at 115200 baud. The
   board has two serial ports, and the console is the second one. On Linux this
   is usually `/dev/ttyACM1`.

The console shows `client unprovisioned`. The software runs, but the device has
no identity and no server yet.

## Give the device its keys

This part is called *provisioning*. First the device creates its pair of keys.
Then it gets the name and the credential of its server. At last the server gets
the credential of the device. The script `provision.py` does the first two over
the serial port.

8. Close the terminal program, because the script needs the port. Install the
   library of the script:

   ```
   pip install pyserial
   ```

9. Run the script with the port from step 7 and the digits from step 3.
   `--subject` is a name of your choice for the device:

   ```
   courier-zephyr/scripts/provision.py --port /dev/ttyACM1 --subject sensor-1 \
       --server iot.example.com --server-credential <hexadecimal digits>
   ```

   The script prints a line that starts with `/device courier-registration:1:`.

10. Type this line in the terminal of the server. The server prints `device` and
    an identifier.

Nothing in this line is secret, because it contains only the public key. But it
must be the correct line. The server trusts each device whose credential you
enter, so take the line from the device itself.

A second run of the script does not replace the identity of the device.
[Provisioning](https://github.com/courier-protocol/courier-zephyr/blob/main/docs/provisioning.md) explains this, and
how a production line can do this part without a console.

## The first message

When a gateway is near, the device changes to `connecting` and then to `ready`.
After that the server prints the text of the sample:

```
uplink from d43b7acf5035055f to /hello: hello 0
```

If the state stays `connecting`, the key exchange cannot complete. Then check
the parts in the order of the journey. First, the gateway must show
`scan started` and `online`. Second, the server must know the credential of the
device. Third, the address after `--resolve` must be the address of the server.
After you correct an error, the device can need some minutes, because it offers
its message again only after a pause.

## If you restart the server

Do not restart the test server during these experiments. It keeps the common
keys and the list of devices only in memory, so it does not know your device
after a restart. The device still has its keys. It creates new ones only after at
least 24 hours without an answer. The reason for this time is protection: a
gateway could otherwise cause a new key exchange at once with a false message.

If you restarted the server all the same, first enter the line
`/device courier-registration:1:...` in its terminal again. A second run of
`provision.py` prints this line if you did not keep it. The device itself needs
no change. The credential of the server is in `target/demo` and stays the same
after a restart, so the device still accepts this server.

Then wait. After the 24 hours the device creates new keys with the next gateway,
and new messages arrive. Messages that it encrypted before are lost.

If you do not want to wait, erase the chip in place of this. That removes the
firmware and all keys of the device, so you repeat steps 6 to 10 after it:

```
nrfutil device recover
```

A server for a product does not have this problem, if it keeps its data in a
database. [Build a server](server.md#when-the-server-loses-its-data) describes
this, and also what happens when the database is lost.

## Next steps

The samples [telemetry](https://github.com/courier-protocol/courier-zephyr/blob/main/samples/telemetry/README.md)
and [command](https://github.com/courier-protocol/courier-zephyr/blob/main/samples/command/README.md) show values
that collect without a gateway, and requests of the server. For an application of
your own, continue with
[Getting started](https://github.com/courier-protocol/courier-zephyr/blob/main/docs/getting-started.md#your-own-application)
in the library.

On this page the gateway was a program in a terminal. For a longer test it must
run alone and start again after a power failure: [Run a gateway](gateway.md).
