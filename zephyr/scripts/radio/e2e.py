#!/usr/bin/env python3
"""End-to-end test of the device sample on native_sim without hardware.

The device runs the sample application. Two virtual Bluetooth controllers (Bumble) share one
virtual link. The program `peer` (crates/courier-zephyr/examples/peer.rs) holds the gateway and
the server state machines of this repository, in one process and without TLS. This script
connects `peer` to the second controller.

Steps: provisioning, handshake, sensor value, command, configuration value, restart of the
device with the same flash file, sensor value under the same context.

Usage: e2e.py <zephyr.exe> <peer> [port]      uses two TCP ports, from 9010 on
Exit code 0 on success.
"""
import asyncio
import os
import re
import sys
import tempfile
import time

from bumble.controller import Controller
from bumble.core import UUID
from bumble.device import Device, Peer
from bumble.hci import Address
from bumble.link import LocalLink
from bumble.transport import open_transport

PROFILE_L = UUID("c616955a-b6d2-418a-b730-52c9e8818982")
TRANSFER = UUID("6618bec3-cc2b-4b70-a36a-a9809677fdec")
SERVER_NAME = "iot.example.com"
GET, POST, PUT = 1, 2, 3


class Lines:
    """A process with a line interface on stdin and stdout."""

    def __init__(self, name, show):
        self.name, self.show, self.lines, self.on_line = name, show, [], None

    async def start(self, *args):
        self.process = await asyncio.create_subprocess_exec(
            *args, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT)
        self.task = asyncio.create_task(self.pump())

    async def pump(self):
        while line := await self.process.stdout.readline():
            text = line.decode(errors="replace").rstrip()
            if self.on_line and self.on_line(text):
                continue
            self.lines.append(text)
            if self.show:
                print(f"  {self.name}| {text}", flush=True)

    def send(self, text):
        self.process.stdin.write(text.encode() + b"\n")

    async def expect(self, part, start=0, timeout=90):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for line in self.lines[start:]:
                if part in line:
                    return line
            await asyncio.sleep(0.02)
        raise TimeoutError(f"{self.name}: no '{part}' within {timeout} s")

    async def count(self, part, number, timeout=90):
        end = time.monotonic() + timeout
        while sum(part in line for line in self.lines) < number:
            if time.monotonic() > end:
                raise TimeoutError(f"{self.name}: not {number} times '{part}'")
            await asyncio.sleep(0.02)

    def times(self, part):
        """Number of log lines. The shell repeats a line when it draws the prompt again."""
        stamp = re.compile(r"\[\d\d:\d\d:\d\d\.[\d,]+\]")
        return len({stamp.search(x).group() for x in self.lines if part in x and stamp.search(x)})

    async def stop(self):
        if self.process.returncode is None:
            self.process.kill()
        await self.process.wait()
        self.task.cancel()


class Radio:
    """The Bluetooth central of the gateway."""

    def __init__(self, central, peer):
        self.central, self.peer, self.connection, self.transfer = central, peer, None, None
        self.addresses = {}
        self.writes = asyncio.Queue()
        self.count = 0
        self.t0 = time.monotonic()
        central.on("advertisement", self.advertisement)
        peer.on_line = self.action
        self.task = asyncio.create_task(self.writer())

    def advertisement(self, adv):
        address = bytes(adv.address)[:6]
        self.addresses[address.hex()] = adv.address
        self.peer.send(f"adv {address.hex()} {int(adv.is_connectable)} {bytes(adv.data).hex()}")

    def action(self, line):
        word, _, rest = line.partition(" ")
        if word == "connect":
            self.log(f"connect {rest}")
            asyncio.create_task(self.connect(self.addresses[rest]))
        elif word == "write":
            self.writes.put_nowait(bytes.fromhex(rest))
        elif word == "disconnect":
            self.writes.put_nowait(None)
        else:
            return False
        return True

    async def connect(self, address):
        try:
            await self.central.stop_scanning()
            self.connection = await asyncio.wait_for(self.central.connect(address), 10)
            self.connection.on("disconnection", self.disconnected)
            peer = Peer(self.connection)
            mtu = await peer.request_mtu(247)
            service = (await peer.discover_services([PROFILE_L]))[0]
            self.transfer = (await service.discover_characteristics([TRANSFER]))[0]
            await self.transfer.discover_descriptors()
            self.count += 1
            first = asyncio.Event()

            def frame(value):
                # The device can send its first frame before `subscribe` returns.
                if not first.is_set():
                    first.set()
                    self.peer.send(f"connected {mtu}")
                self.peer.send(f"frame {bytes(value).hex()}")

            await self.transfer.subscribe(frame)
            if not first.is_set():
                first.set()
                self.peer.send(f"connected {mtu}")
        except Exception as e:  # noqa: BLE001, every failure is a failed connection
            print(f"  radio| connect failed: {e!r}")
            self.peer.send("connect-failed")
            await self.scan()

    def log(self, text):
        print(f"  {time.monotonic() - self.t0:6.1f} radio| {text}", flush=True)

    def disconnected(self, _reason):
        self.log("disconnected")
        self.connection = None
        self.peer.send("disconnected")
        asyncio.create_task(self.scan())

    async def scan(self):
        await self.central.start_scanning(active=False, filter_duplicates=False)

    async def writer(self):
        while True:
            frame = await self.writes.get()
            if self.connection is None:
                continue
            try:
                if frame is None:
                    await self.connection.disconnect()
                else:
                    await self.transfer.write_value(frame, with_response=False)
                    if self.writes.empty():
                        self.peer.send("written")
            except Exception as e:  # noqa: BLE001
                print(f"  radio| {e!r}")


async def run(exe, peer_exe, port):
    link = LocalLink()
    flash = os.path.join(tempfile.mkdtemp(prefix="courier-e2e-"), "flash.bin")
    peer = Lines("peer", True)
    await peer.start(peer_exe, SERVER_NAME)
    cred_r = (await peer.expect("cred_r ")).split()[1]

    radio_controller = Controller("gateway", link=link, public_address="E0:E1:E2:E3:E4:E5")
    central = Device.with_hci("gateway", Address("E0:E1:E2:E3:E4:E5"), radio_controller,
                              radio_controller)
    await central.power_on()
    radio = Radio(central, peer)

    async def boot(transport, port, *extra):
        controller = Controller("device", host_source=transport.source,
                                host_sink=transport.sink, link=link,
                                public_address="F0:F1:F2:F3:F4:F5")
        device = Lines("device", True)
        await device.start(exe, f"-bt-dev=127.0.0.1:{port}", "-uart_stdinout",
                           f"-flash={flash}", *extra)
        await device.expect("Courier device sample", timeout=20)
        return device, controller

    device = None
    try:
        t0 = time.monotonic()
        async with await open_transport(f"tcp-server:127.0.0.1:{port}") as transport:
            device, controller = await boot(transport, port, "-flash_erase")
            device.send("courier provision e2e-1")
            line = await device.expect("courier-registration:1:")
            peer.send("device " + line.split("courier-registration:1:")[1].strip())
            device.send(f"courier bind {SERVER_NAME} {cred_r}")
            await device.expect("binding 0 to")
            await radio.scan()

            await peer.expect("context")
            print(f"ok: handshake complete after {time.monotonic() - t0:.1f} s")
            await peer.expect("uplink 0.02 temp ")
            print("ok: the server has the first sensor value")
            await device.expect("response 2.04")


            # The gateway connects to a device at most once per minute (hold-down,
            # spec.md, Section 4.6).
            # The requests therefore go out together.
            peer.send(f"request {PUT} interval 10")
            peer.send(f"request {PUT} interval 5")
            peer.send(f"request {POST} identify 2")
            peer.send(f"request {POST} unknown 1")
            await peer.count("response 2.04", 2)
            await peer.expect("response 4.00")
            await peer.expect("response 4.04")
            await device.expect("led off")
            assert device.times("interval 10 s") == 1
            assert device.times("identify for 2 s") == 1
            print("ok: configuration value stored, invalid value refused, command executed once")
            await device.stop()

        # The radio of the old process ends with it.
        controller.le_legacy_advertiser.stop()
        link.remove_controller(controller)
        # The process ended without notice. The state is in the flash file.
        count = len(peer.lines)
        async with await open_transport(f"tcp-server:127.0.0.1:{port + 1}") as transport:
            device, controller = await boot(transport, port + 1)
            await device.expect("interval 10 s")
            await peer.expect("uplink 0.02 temp ", start=count)
            peer.send(f"request {GET} interval ")
            await peer.expect("response 2.05 10")
            assert not any(x.startswith("no-response") for x in peer.lines)
            print("ok: after a restart the device keeps its interval and its context")
        print(f"PASS, {radio.count} connections, {time.monotonic() - t0:.0f} s")
        return 0
    finally:
        radio.task.cancel()
        await peer.stop()
        if device:
            await device.stop()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(asyncio.run(run(sys.argv[1], sys.argv[2],
                             int(sys.argv[3]) if len(sys.argv) > 3 else 9010)))
