# Courier gateway on a Raspberry Pi

Experimental. The protocol and this implementation have no cryptographic
review. The gateway needs no trust: it holds no keys and sees only encrypted
messages. The program is the demo gateway of `crates/courier-demo`, built
without the feature `server`. Its dependency tree then has no crate that
handles device or server keys.

State: 2026-12-25. The 32-bit program ran in an emulated ARMv7 machine with
Debian 11, Linux 5.10, BlueZ 5.55 and this systemd unit, against a virtual
Bluetooth controller. It also ran on a Raspberry Pi 3B with Raspbian 11 and
its built-in Bluetooth, without this systemd unit, and transferred firmware
to a Thingy:53 at about 2 KB/s.

The Raspberry Pi 3 has one radio for Bluetooth and Wi-Fi. A permanent scan
blocks the Wi-Fi, so the gateway pauses the scan while a request to a server
runs. Use Ethernet if possible.

Open problem: on the Raspberry Pi 3B the Bluetooth chip stopped to answer
after a connection broke off in the middle of a transfer (`link tx timeout`,
`command tx timeout` in `dmesg`). The gateway does not repair this. A restart
of `hciuart` alone did not help. It worked again after the power line of the
chip (`BT_ON`) was switched off and on, followed by a restart of `hciuart`
and `bluetoothctl power on`.

## Build

Build on a computer with Docker, not on the Raspberry Pi:

```
deploy/raspberry-pi/build.sh
```

| Artefact | System |
|----------|--------|
| `target/raspberry-pi/armhf/courier-gateway` | 32-bit Raspberry Pi OS 11 and later (ARMv7, hard float, glibc 2.31). Not for ARMv6 (first Raspberry Pi, Zero). |
| `target/raspberry-pi/arm64/courier-gateway` | 64-bit Raspberry Pi OS 11 and later |

The script also starts the 32-bit program once under emulation. The test
with the emulated machine is `deploy/raspberry-pi/vm-test.sh`. It needs the
results of `zephyr/scripts/system-test.sh`. `scripts/ci-zephyr.sh` runs all
of it.

## Install

Copy the program and `courier-gateway.service` to the Raspberry Pi. Then, on
the Raspberry Pi:

```
sudo apt install bluez libdbus-1-3
sudo adduser --system --group --no-create-home courier-gateway
sudo install -m 755 courier-gateway /usr/local/bin/
sudo install -m 644 courier-gateway.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now courier-gateway
journalctl -u courier-gateway -f
```

The log shows `scan started` and then `online`. The program ends if there is
no Bluetooth adapter or if the adapter is switched off. systemd starts it
again after 10 s. If the adapter stays off, check `rfkill list` and
`bluetoothctl show`.

The unit removes all capabilities, makes the file system read-only and
allows no write access. The program opens no port. It needs outgoing TCP
connections to port 443 and DNS. `systemd-analyze security courier-gateway`
shows the result on the system.

The gateway needs no pairing: the devices have no pairing code, and OSCORE
protects the messages. Whether BlueZ 5.55 accepts a pairing request of
another device without an agent was not verified. Switch the property off
after each start of `bluetooth.service`:

```
bluetoothctl pairable off
```

## Test server

Without options the gateway serves every Courier device near it, and
connects only to public servers with a public certificate. For the demo
server in a local network, write `/etc/default/courier-gateway`:

```
COURIER_GATEWAY_OPTIONS=--verbose --allow-private --ca /etc/courier-ca.pem --resolve iot.example.com=192.0.2.10:8443
```

`ca.pem` comes from `courier-setup`. It is a public certificate. Copy no
other file of that directory to the Raspberry Pi: they are private keys.

`--allow-private` lets a device name a server in the local network. Do not
use it in a network with other services.

## Limits

- The gateway keeps undelivered messages in memory. A restart loses them.
  The devices send them again.
- It does not announce that it goes offline (`Event::PrepareOffline`). It
  keeps messages of devices while it is offline, but it has no messages for
  devices that the server did not send before.
- The controller of the Raspberry Pi 3 Model B has Bluetooth 4.1 without
  Data Length Extension. The link sends 27 bytes per packet. The throughput
  with a Thingy:53 was about 2 KB/s. A firmware update can need several
  sessions.
- BlueZ before 5.62 does not report the ATT_MTU. The gateway reads it with
  the method `AcquireWrite`. Tested with BlueZ 5.55.
- `Restart=always` hides a permanent fault. Watch the log.

## First test with real hardware

Keep the devices in one room. Use a test server with test keys only.

Preparation, on the computer:

1. Run `scripts/ci-zephyr.sh <west workspace>`. It must pass.
2. `cargo run -p courier-demo --bin courier-setup -- --dir target/demo`
3. `cargo run -p courier-demo --bin courier-server -- --dir target/demo --listen 0.0.0.0:8443`
   The program prints `credential <hex>`. The device needs this value.

Step 1, gateway alone:

1. Install the gateway as above, with the options for the test server.
2. Check the log for `scan started` and `online`.
3. Stop and start `bluetooth.service`. The gateway must start its scan again.

Step 2, `native_sim` with a second Bluetooth adapter against the Raspberry Pi:

1. Use a Linux computer with a USB adapter (Bluetooth 5.0 or later). It must
   be another computer than the Raspberry Pi, or an additional adapter
   `hci1`. Do not use the adapter of the gateway.
2. Build the sample on this computer or in the container:
   `zephyr/scripts/build-native-sim.sh`. For the Raspberry Pi itself use
   `zephyr/scripts/debian11-toolchain.sh` and
   `zephyr/scripts/build-native-sim-armv7.sh`.
3. `sudo hciconfig hci1 down`, so that BlueZ does not use the adapter.
4. `sudo ./zephyr.exe -bt-dev=hci1 -uart_stdinout -flash=flash.bin`
   The program needs `CAP_NET_ADMIN`.
5. In its shell: `courier provision test-1`. Copy the line
   `courier-registration:1:...` to the server: `/device <line>`.
6. In its shell: `courier bind iot.example.com <hex of the server>`.
7. Expected on the server: `uplink from <kid> to /temp: ...` in less than
   30 s. Expected on the device: `response 2.05`.
8. On the server: `/put interval 60`. Expected in less than 3 minutes:
   `response 2.04`.
9. Stop the program and start it again with the same flash file. The interval
   stays 60 s, and the server shows the next value.
10. Disconnect the network cable of the Raspberry Pi for 5 minutes. The log
    shows `offline`. Connect it again. The server shows the values of this
    time.

Step 3, nRF54L15 DK:

1. Flash the variant `update` (`zephyr/README.md`, "Flash").
2. Repeat 5 to 10 of step 2 over the serial console of the DK, 115200 baud.
   In place of 9, press the reset button.
3. Update: build an image with a higher version and create a release
   (`zephyr/README.md`, "Firmware update"). On the server: `/offer DIR`.
   Record the time from here. Expected: `state 1`, `state 2`, later `state 5`, a restart of the device,
   `state 6`.
4. Refusal: `/offer` with a release of another key. Expected: `state 8`,
   `error -24`. The device does not restart.
5. Return to the old image: offer an image whose local test fails. Expected:
   two restarts, `state 7`.
6. Remove the power during the swap. Expected: MCUboot completes the swap at
   the next start.
7. Trial boot without a start: offer an image that sleeps for ever at the
   begin of `main()`. Expected: the console shows `trial boot: the image has
   330 s`, a restart after 330 s, the old version, and `state 7` on the
   server. Repeat with an image that disables interrupts and loops. Expected:
   the watchdog restarts the device after 360 s.
8. Debug port lock, as the last test: it needs a `recover`, which erases the
   chip. Flash `production-test-key`. Try to attach a debugger, also with a
   reset held (`nrfutil device read --address 0x0 --direct`, J-Link "connect
   under reset"). Expected: every attempt fails until `nrfutil device recover`.

Record for each step: time, distance, number of sessions, and for the update
the time for the transfer. These values are not known today: the time for
the handshake on the nRF54L15, the stack use with the FPU, the throughput
with the controller of the Raspberry Pi.
