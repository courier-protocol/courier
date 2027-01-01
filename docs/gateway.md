# Run a gateway

A gateway helps devices only while it is near them, has power and is online. A
terminal window is not sufficient for this. Because no public network of gateways
exists, you are probably the operator yourself, with one gateway near each group
of devices. This page shows how a gateway runs without attention on a small
computer, and what you must know as its operator.

## What you carry

As the operator you transport messages of devices that you possibly do not know.
You cannot read them, and the gateway has no key that somebody could steal. You
also need no account at a server.

But you can see which servers the devices near you use. In the other direction,
each server sees the internet address of your gateway and the time of the
contact. The gateway program does not send your location. It has no option for
it.

A stranger can bring a device that names any server. For this case the gateway
has two rules. It sends data only to a host that has a valid certificate for
this name and says that it is a Courier server. It also refuses all addresses in
your own network. The program opens no port. It needs outgoing connections to
TCP port 443 and to DNS, the service that finds the address of a name. A list of
permitted servers does not exist. The option `--ca` below limits the gateway in a
different way, to the servers with a certificate of one authority.

## What it needs

The program runs on Linux with BlueZ 5 and one Bluetooth adapter. A test over
real Bluetooth exists for a Raspberry Pi 3B with Raspbian 11 and its built-in
Bluetooth. The build script makes no program for the first Raspberry Pi and the
first Raspberry Pi Zero, because their processor (ARMv6) is older.

The Raspberry Pi 3 has one radio for Bluetooth and Wi-Fi. If the gateway listens
for devices all the time, it blocks the Wi-Fi. It therefore interrupts the
listening while it speaks to a server. Connect the Raspberry Pi with a network
cable if you can.

You can install the program directly or as a container:

| Way | Good for | State |
|-----|----------|-------|
| [Program with systemd](../deploy/raspberry-pi/README.md), the service manager of Linux | A Raspberry Pi | The program ran on a Raspberry Pi 3B. The systemd unit, the file that starts it as a service, ran only in an emulated machine. |
| [Container](../deploy/container/README.md) | A Linux machine with Docker | Tested with a simulated Bluetooth service, not with a real adapter |
| [Kubernetes](../deploy/container/README.md#kubernetes) | Many machines with adapters | The pod started. Not tested with a real adapter. |

## Install it on a Raspberry Pi

These steps use the systemd unit. On a real Raspberry Pi you are thus possibly
the first to do them as a whole.

The Raspberry Pi is slow for a build. Therefore you build on another computer
with Docker and copy the result. The
[guide in the deploy directory](../deploy/raspberry-pi/README.md) has more
details.

1. Build the program on your computer:

   ```
   deploy/raspberry-pi/build.sh
   ```

   The results are in `target/raspberry-pi/armhf` for a 32-bit system and in
   `target/raspberry-pi/arm64` for a 64-bit system.

2. Copy the correct `courier-gateway` and the file
   `deploy/raspberry-pi/courier-gateway.service` to the Raspberry Pi.

3. Install both on the Raspberry Pi:

   ```
   sudo apt install bluez libdbus-1-3
   sudo adduser --system --group --no-create-home courier-gateway
   sudo install -m 755 courier-gateway /usr/local/bin/
   sudo install -m 644 courier-gateway.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now courier-gateway
   ```

4. Look at the log:

   ```
   journalctl -u courier-gateway -f
   ```

   It shows `scan started` and then `online`.

`scan started` means that the Bluetooth adapter works. `online` means only that
the computer has a network address. It does not show that a server answers. The
sure sign is a message that arrives at the server.

## Options

Without options the gateway serves all Courier devices near it. This is the
correct setting for public servers. A test server has a private certificate and
a private address, so it needs exceptions:

| Option | Effect |
|--------|--------|
| `--ca FILE` | Accepts only certificates of the authority in this file, in place of the public authorities |
| `--resolve NAME=IP:PORT` | Uses this address for the server name, without DNS |
| `--allow-private-for NAME` | Permits a server with this name in your own network. With `--resolve` for the same name each address passes, because you typed it. Repeat it for more names |
| `--allow-private` | Switches the address rule off for every name |
| `--no-blob` | Does not transfer large data, thus also no firmware |
| `--no-wait` | Does not wait for requests to devices. Without this option the gateway holds one connection open to each server that offers it and that has a device near the gateway. |
| `--verbose` | Writes more details into the log |

With `--ca` the gateway serves only servers of this one authority. With
`--allow-private` a strange device can cause connections into your own network.
Use this option only for tests, or restrict the connections with a firewall. For a
server in your own network use `--allow-private-for` with its name. The gateway then
connects to this name also at the addresses 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
and fc00::/7, and at addresses in the networks of its own interfaces. It refuses
loopback, link-local and multicast addresses, 0.0.0.0/8 and 100.64.0.0/10, except when
`--resolve` gives the address for this name.

With systemd, write the options into the file `/etc/default/courier-gateway`:

```
COURIER_GATEWAY_OPTIONS=--allow-private-for iot.example.com --ca /etc/courier-ca.pem --resolve iot.example.com=192.0.2.10:8443
```

## When something goes wrong

A gateway may fail without a loss of messages, because each device keeps its
messages until the server answers. The gateway itself keeps undelivered messages
only in memory. After a restart they are gone there, and the devices offer them
again.

If the adapter is switched off or lost, the program ends. systemd or Docker then
starts it again. Because of this, a permanent fault looks like an endless series
of starts in the log. In this case look at `rfkill list` and
`bluetoothctl show`.

One fault is known that the gateway does not repair. On the Raspberry Pi 3B the
Bluetooth chip can stop to answer when a connection breaks off during a
transfer. The gateway then runs, but it reaches no device. You recognize the
fault in the output of `dmesg`, which contains `link tx timeout` and
`command tx timeout`.

A restart of `hciuart`, the service that connects the chip to Linux, was not
sufficient. In the test, the chip worked again after its power line with the
name `BT_ON` was switched off and on.
Then a restart of `hciuart` and the command `bluetoothctl power on` followed. The
record of this test does not contain the command for the power line, and this
project has no script for it.

If you have this fault, disconnect the Raspberry Pi from its power supply and
connect it again. This also takes the power from the chip, but nobody tested if
it is sufficient. For a gateway that you cannot reach, the fault is a serious
limit. Another Linux computer or a USB Bluetooth adapter possibly does not have
it, but there is no test of that either.

The gateway is now ready, and it carries the messages of your devices. They still
arrive at the test server. The next page shows what a server of your own needs:
[Build a server](server.md).
