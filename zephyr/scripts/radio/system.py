#!/usr/bin/env python3
"""System test: the Zephyr device sample on native_sim, the programs `courier-gateway` and
`courier-server` with HTTPS between them, and MCUboot, all without hardware.

Two virtual Bluetooth controllers (Bumble) share one virtual link. The device uses the first one
over HCI. The second one is the radio of the gateway: it is connected with the option
--radio-bridge (crates/courier-demo/src/bridge.rs). Keys are created for each run.

Scenarios:
  telemetry  provisioning, handshake, sensor value with response, requests to the device, restart
             with the same flash file, gateway without network with later delivery
  update     signed update, trial boot by MCUboot, confirmation, refusal of an older and of the
             same sequence number, update with a failed local test, return to the old image
  refusal    foreign signature, wrong content key (changed image), blocks changed on the radio
  trial      a new image that hangs or fails before the stack starts resets itself and is
             reverted
  attack     image changed in the flash memory: before the activation and after it
  raspberry_pi  the armhf gateway in an emulated machine with Debian 11 and BlueZ 5.55
             (deploy/raspberry-pi/vm-test.sh): handshake, request to the device, update

A reset of the device ends its process. The test then runs MCUboot (native_sim) on the flash
file, and starts the device again.

Usage: system.py --sim EXE --mcuboot EXE --bin DIR --boot-key PEM --author-key PEM
                 [--port N] [--work DIR] SCENARIO
Exit code 0 on success. Each scenario uses 10 TCP ports from N on.
"""
import argparse
import asyncio
import json
import os
import secrets
import subprocess
import tempfile
import time

from bumble.controller import Controller
from bumble.device import Device, Peer
from bumble.hci import Address, HCI_Error
from bumble.link import LocalLink
from bumble.transport import open_transport

from e2e import PROFILE_L, TRANSFER, Lines

SERVER_NAME = "iot.example.com"
IMGTOOL = os.environ.get("IMGTOOL", "/zephyrproject/bootloader/mcuboot/scripts/imgtool.py")
# Defaults of the sample (zephyr/samples/device/Kconfig).
VENDOR = "0e4c8a7ab1d24f0d9f3de9c1a5b76210"
CLASS = "5d1f3b2c6a7848e2a0b94c1d8e7f6031"
# Partitions of native_sim.
SLOT0, SLOT1, SLOT_SIZE, SECTOR = 0xC000, 0x75000, 0x69000, 0x1000
# The gateway connects to a device once per minute (spec.md, Section 4.6).
SESSION = 100


class BridgeRadio:
    """The Bluetooth central of the gateway, controlled over TCP."""

    def __init__(self, central):
        self.central, self.links, self.addresses, self.out = central, {}, {}, None
        self.connections, self.t0 = 0, time.monotonic()
        # Number of frames with a part of a blob that the radio changes.
        self.damage = 0
        self.damaged = 0
        central.on("advertisement", self.advertisement)

    async def listen(self, port):
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", port)

    def log(self, text):
        print(f"  radio| {time.monotonic() - self.t0:6.1f} {text}", flush=True)

    def send(self, line):
        if line.startswith(("conn", "disc")):
            self.log(line)
        if self.out:
            self.out.write(line.encode() + b"\n")

    def advertisement(self, adv):
        address = bytes(adv.address)[:6].hex()
        self.addresses[address] = adv.address
        if adv.is_connectable:
            self.send(f"adv {address} {bytes(adv.data).hex()}")

    async def scan(self):
        for _ in range(20):
            try:
                await self.central.start_scanning(active=False, filter_duplicates=False)
                return
            except (AssertionError, HCI_Error) as e:
                # The virtual controller still ends the last operation.
                self.log(f"scan: {e!r}")
                await asyncio.sleep(0.2)

    async def serve(self, reader, writer):
        self.out = writer
        await self.scan()
        while line := await reader.readline():
            word, *rest = line.decode().split()
            if word != "write":
                self.log(line.decode().strip())
            if word == "connect":
                queue = self.links[rest[1]] = asyncio.Queue()
                asyncio.create_task(self.link(rest[0], rest[1], queue))
            elif rest[0] in self.links:
                self.links[rest[0]].put_nowait(
                    bytes.fromhex(rest[1]) if word == "write" else None)
        self.out = None

    async def link(self, address, conn, queue):
        connection = None
        try:
            await self.central.stop_scanning()
            connection = await asyncio.wait_for(self.central.connect(self.addresses[address]), 10)
            closed = asyncio.Event()

            def on_closed(_reason):
                closed.set()
                queue.put_nowait(None)

            connection.on("disconnection", on_closed)
            peer = Peer(connection)
            mtu = await peer.request_mtu(247)
            service = (await peer.discover_services([PROFILE_L]))[0]
            transfer = (await service.discover_characteristics([TRANSFER]))[0]
            await transfer.discover_descriptors()
            ready = asyncio.Event()

            def frame(value):
                # The device can send its first frame before `subscribe` returns.
                if not ready.is_set():
                    ready.set()
                    self.send(f"connected {conn} {mtu}")
                self.send(f"frame {conn} {bytes(value).hex()}")

            await transfer.subscribe(frame)
            if not ready.is_set():
                ready.set()
                self.send(f"connected {conn} {mtu}")
            self.connections += 1
        except Exception as e:  # noqa: BLE001, every failure is a failed connection
            self.log(f"connect failed: {e!r}")
            if connection:
                try:
                    await asyncio.wait_for(connection.disconnect(), 5)
                except Exception:  # noqa: BLE001
                    pass
            self.links.pop(conn, None)
            self.send(f"connect-failed {address}")
            await self.scan()
            return
        try:
            while (data := await queue.get()) is not None:
                if self.damage and data[0] >> 6 == 2 and len(data) > 200:
                    data = data[:100] + bytes([data[100] ^ 1]) + data[101:]
                    self.damage -= 1
                    self.damaged += 1
                await transfer.write_value(data, with_response=False)
                if queue.empty():
                    self.send(f"written {conn}")
        except Exception as e:  # noqa: BLE001
            self.log(repr(e))
        if not closed.is_set():
            try:
                await connection.disconnect()
            except Exception as e:  # noqa: BLE001
                self.log(repr(e))
        self.links.pop(conn, None)
        self.send(f"disconnected {conn}")
        await self.scan()


class Link(LocalLink):
    """Bumble names the random address of a controller as the sender. Linux connects with the
    public address."""

    def send_acl_data(self, sender_controller, destination_address, transport, data):
        connection = sender_controller.le_connections.get(destination_address)
        receiver = self.find_le_controller(destination_address)
        if connection is None or receiver is None:
            return
        asyncio.get_running_loop().call_soon(
            lambda: receiver.on_link_acl_data(connection.self_address, transport, data))


class PacedSink:
    """Passes packets to the device with the rate of a fast Bluetooth link. The virtual link has
    no flow control, and native_sim drops packets when its buffers are full. A real link layer
    repeats a packet until the device has a buffer for it."""

    def __init__(self, sink):
        self.sink, self.queue = sink, asyncio.Queue()
        self.task = asyncio.create_task(self.run())

    def on_packet(self, packet):
        self.queue.put_nowait(packet)

    async def run(self):
        while True:
            packet = await self.queue.get()
            self.sink.on_packet(packet)
            if packet[0] == 2:
                await asyncio.sleep(0.0015)


class System:
    def __init__(self, options, address):
        self.o, self.address, self.port = options, address, options.port
        self.dir = tempfile.mkdtemp(prefix=f"courier-{options.scenario}-", dir=options.work)
        self.flash = f"{self.dir}/flash.bin"
        self.boots = 0
        self.device = self.controller = self.transport = None
        self.t0 = time.monotonic()

    def ok(self, text):
        print(f"ok {time.monotonic() - self.t0:6.1f} s: {text}", flush=True)

    def tool(self, *args):
        return subprocess.run(args, check=True, capture_output=True, text=True).stdout

    def bin(self, name):
        return os.path.join(self.o.bin, name)

    async def start(self, flash=None):
        self.tool(self.bin("courier-setup"), "--dir", f"{self.dir}/keys", "--name", SERVER_NAME)
        self.server = Lines("server", True)
        await self.server.start(self.bin("courier-server"), "--dir", f"{self.dir}/keys",
                                "--listen", f"{self.address}:{self.port}")
        credential = (await self.server.expect("credential ")).split()[1]
        await self.server.expect("https://")

        self.link = Link()
        if self.o.machine:
            await self.start_machine()
        else:
            await self.start_radio()
        if flash:
            with open(self.flash, "wb") as f:
                f.write(flash)
        await self.boot(*([] if flash else ["-flash_erase"]))
        self.device.send("courier provision test-1")
        line = await self.device.expect("courier-registration:1:")
        # The operator copies this line from the console of the device to the server.
        self.server.send("/device " + line[line.index("courier-registration:1:"):].strip())
        await self.server.expect("device ")
        self.device.send(f"courier bind {SERVER_NAME} {credential}")
        await self.device.expect("binding 0 to")
        self.ok("the device created its key and has a binding")
        await self.server.expect("uplink from ", timeout=120)
        self.ok("handshake complete, the server shows the first sensor value")

    async def start_radio(self):
        controller = Controller("gateway", link=self.link, public_address="E0:E1:E2:E3:E4:E5")
        self.gateway_controller = controller
        central = Device.with_hci("gateway", Address("E0:E1:E2:E3:E4:E5"), controller, controller)
        await central.power_on()
        self.radio = BridgeRadio(central)
        await self.radio.listen(self.port + 1)
        await self.start_gateway()

    async def start_machine(self):
        """The gateway runs on an emulated 32-bit ARM machine. Its kernel and BlueZ use the
        virtual controller."""
        hci = self.port + 10
        transport = await open_transport(f"tcp-server:127.0.0.1:{hci}")
        self.gateway_controller = Controller(
            "gateway", host_source=transport.source, host_sink=transport.sink, link=self.link,
            public_address="E0:E1:E2:E3:E4:E5")
        files = {"/ca.pem": f"{self.dir}/keys/ca.pem",
                 "/courier-gateway": f"{self.o.machine}/armhf/courier-gateway"}

        async def http(reader, writer):
            path = (await reader.readline()).split()[1].decode()
            while (await reader.readline()).strip():
                pass
            if path == "/restart" and not self.restart.is_set():
                writer.write(b"HTTP/1.0 404 Not Found\r\n\r\n")
                await writer.drain()
                writer.close()
                return
            if path == "/restart":
                body = b"\n"
            elif path == "/date":
                body = str(int(time.time())).encode()
            else:
                with open(files[path], "rb") as f:
                    body = f.read()
            writer.write(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            await writer.drain()
            writer.close()

        self.restart = asyncio.Event()
        self.files = await asyncio.start_server(http, "127.0.0.1", hci + 1)
        self.gateway = Lines("machine", True)
        await self.gateway.start(
            "qemu-system-arm", "-M", "virt,highmem=off", "-cpu", "cortex-a7", "-m", "768", "-nographic",
            "-no-reboot", "-kernel", f"{self.o.machine}/vm/zImage",
            "-initrd", f"{self.o.machine}/vm/root.cpio.gz",
            "-append", f"console=ttyAMA0 quiet rdinit=/init "
            "systemd.journald.forward_to_console=1 systemd.show_status=0 "
            f"files={hci + 1} "
            f"server={self.port} trace={os.environ.get('TRACE', '')}",
            "-chardev", f"socket,id=hci,host=127.0.0.1,port={hci}",
            "-device", "pci-serial,chardev=hci",
            "-netdev", "user,id=n", "-device", "virtio-net-device,netdev=n")
        await self.gateway.expect("scan started", timeout=300)
        self.ok("the machine runs: " + await self.gateway.expect("machine: "))

    async def start_gateway(self):
        self.gateway = Lines("gateway", True)
        await self.gateway.start(
            self.bin("courier-gateway"), "--ca", f"{self.dir}/keys/ca.pem", "--resolve",
            f"{SERVER_NAME}={self.address}:{self.port}", "--allow-private", "--verbose",
            "--radio-bridge", f"127.0.0.1:{self.port + 1}")
        await self.gateway.expect("radio bridge open")

    async def boot(self, *extra):
        """Starts the device. The port is new: the last one can be in TIME_WAIT."""
        port = self.port + 2 + self.boots % 8
        self.boots += 1
        self.transport = await open_transport(f"tcp-server:127.0.0.1:{port}")
        self.controller = Controller(
            "device", host_source=self.transport.source,
            host_sink=PacedSink(self.transport.sink), link=self.link,
            public_address="F0:F1:F2:F3:F4:F5")
        self.device = Lines("device", True)
        await self.device.start(self.o.sim, f"-bt-dev=127.0.0.1:{port}", "-uart_stdinout",
                                f"-flash={self.flash}", *extra)
        await self.device.expect("Courier device sample", timeout=20)

    async def power_off(self):
        """The process ends without notice, or has ended with a reset."""
        await self.device.stop()
        self.controller.le_legacy_advertiser.stop()
        # The gateway sees a supervision timeout.
        for c in list(self.gateway_controller.le_connections.values()):
            self.gateway_controller.on_le_disconnected(c, 0x08)
        self.link.remove_controller(self.controller)
        await self.transport.close()

    async def reset(self, timeout=30):
        """Waits for the reset that the device does by itself."""
        await asyncio.wait_for(self.device.process.wait(), timeout)
        await self.power_off()

    async def bootloader(self):
        """Runs MCUboot on the flash file. Returns its messages."""
        p = await asyncio.create_subprocess_exec(
            self.o.mcuboot, f"-flash={self.flash}", "-stop_at=60", "-no-rt", cwd=self.dir,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        text = (await asyncio.wait_for(p.communicate(), 60))[0].decode(errors="replace")
        for line in text.splitlines():
            print(f"  mcuboot| {line}", flush=True)
        return text

    async def alone(self, *extra):
        """Runs the device image without a radio, in simulated time. Returns its messages.

        The run ends with the reset of the device, or after one hour of simulated time.
        """
        p = await asyncio.create_subprocess_exec(
            self.o.sim, f"-flash={self.flash}", "-no-rt", "-stop_at=3600", *extra, cwd=self.dir,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        text = (await asyncio.wait_for(p.communicate(), 120))[0].decode(errors="replace")
        for line in text.splitlines():
            print(f"  alone| {line}", flush=True)
        return text

    async def status(self, *parts, start=0, timeout=SESSION):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for line in self.server.lines[start:]:
                if line.startswith("fw-status ") and all(p in line for p in parts):
                    return line
            await asyncio.sleep(0.05)
        raise TimeoutError(f"no fw-status with {parts} within {timeout} s")

    # --- Images and flash file ---------------------------------------------------------------

    def image(self, version, size=60000):
        """An image as MCUboot expects it. The code is random: native_sim does not run it."""
        raw, out = f"{self.dir}/{version}.raw", f"{self.dir}/{version}.bin"
        with open(raw, "wb") as f:
            f.write(secrets.token_bytes(size))
        self.tool("python3", IMGTOOL, "sign", "--key", self.o.boot_key, "--version", version,
                  "--header-size", "0x800", "--pad-header", "--align", "16", "--max-align", "16",
                  "--slot-size", hex(SLOT_SIZE), raw, out)
        with open(out, "rb") as f:
            return out, f.read()

    def release(self, image, sequence, key=None):
        out = f"{self.dir}/release-{len(os.listdir(self.dir))}"
        self.tool(self.bin("courier-suit-tool"), "release", "--key", key or self.o.author_key,
                  "--image", image, "--sequence", str(sequence), "--vendor", VENDOR,
                  "--class", CLASS, "--out", out)
        return out

    def slot0(self, size):
        with open(self.flash, "rb") as f:
            f.seek(SLOT0)
            return f.read(size)

    def change_new_image(self):
        """An attacker with access to the memory changes one bit of the new image."""
        with open(self.flash, "r+b") as f:
            f.seek(SLOT1 + SECTOR + 30000)
            b = f.read(1)[0]
            f.seek(-1, os.SEEK_CUR)
            f.write(bytes([b ^ 1]))

    async def stop(self):
        for p in (self.device, self.gateway, self.server):
            if p:
                await p.stop()


def first_flash(image):
    """Flash memory as the manufacturer delivers it: an image in slot 0, the rest erased."""
    flash = bytearray(b"\xff" * 0x105000)
    flash[SLOT0:SLOT0 + len(image)] = image
    return bytes(flash)


# --- Scenarios -------------------------------------------------------------------------------

async def telemetry(s):
    await s.start()
    await s.device.expect("response 2.05")
    s.ok("the device has the response of the server")

    s.server.send("/put interval 10")
    s.server.send("/put interval 5")
    s.server.send("/post identify 2")
    await s.server.expect("response 2.04", timeout=SESSION)
    await s.server.expect("response 4.00", timeout=SESSION)
    await s.device.expect("led off")
    assert s.device.times("interval 10 s") == 1 and s.device.times("identify for 2 s") == 1
    s.ok("requests to the device: value stored, invalid value refused, command executed once")

    await s.power_off()
    count = len(s.server.lines)
    await s.boot()
    await s.device.expect("interval 10 s")
    s.server.send("/get interval")
    await s.server.expect("response 2.05 10", start=count, timeout=SESSION)
    await s.server.expect("uplink from ", start=count)
    assert not any("keys changed" in x for x in s.server.lines)
    s.ok("after a restart the device keeps its setting and its keys")

    # The gateway loses its network address. It has the consent of the server in its cache.
    route = json.loads(s.tool("ip", "-j", "route", "show", "default"))[0]
    address = next(a for i in json.loads(s.tool("ip", "-j", "addr", "show", route["dev"]))
                   for a in i["addr_info"] if a["family"] == "inet")
    cidr = f"{address['local']}/{address['prefixlen']}"
    s.tool("ip", "addr", "del", cidr, "dev", route["dev"])
    try:
        await s.gateway.expect("offline", timeout=20)
        await asyncio.sleep(1)
        connections, uplinks = s.radio.connections, sum("uplink from" in x for x in s.server.lines)
        end = time.monotonic() + 2 * SESSION
        while s.radio.connections == connections or s.radio.links:
            assert time.monotonic() < end, "no session with the offline gateway"
            await asyncio.sleep(0.2)
        assert sum("uplink from" in x for x in s.server.lines) == uplinks
        s.ok("the gateway without network took messages from the device")
        # The device is off from here. What arrives now was in the gateway.
        await s.power_off()
    finally:
        s.tool("ip", "addr", "add", cidr, "dev", route["dev"])
        s.tool("ip", "route", "replace", "default", "via", route["gateway"])
    count = len(s.server.lines)
    await s.gateway.expect("online", start=len(s.gateway.lines) - 1, timeout=20)
    await s.server.expect("uplink from ", start=count, timeout=60)
    s.ok("the gateway delivered them later, while the device was off")
    await s.boot()
    count = len(s.server.lines)
    await s.server.expect("uplink from ", start=count, timeout=2 * SESSION)
    s.ok("the device continues after it")


async def update(s):
    old_path, old = s.image("1.0.0")
    new_path, new = s.image("1.1.0")
    bad_path, bad = s.image("1.2.0")
    await s.start(first_flash(old))
    await s.device.expect("image version 1.0.0")

    s.server.send(f"/offer {s.release(new_path, 5)}")
    t = time.monotonic()
    await s.reset(300)
    s.ok(f"image of {len(new)} bytes loaded and verified, device reset "
         f"({time.monotonic() - t:.0f} s after the offer)")
    assert s.slot0(len(old)) == old
    text = await s.bootloader()
    assert "Jumping to the first image slot" in text and "Image version: v1.1.0" in text
    assert s.slot0(len(new)) == new
    s.ok("MCUboot verified the new image and swapped the slots")
    await s.boot()
    await s.device.expect("image version 1.1.0")
    await s.device.expect("local test of the new image passed (0)")
    line = await s.status("sequence 5", "state 6")
    assert "error" not in line
    s.ok("the new image confirmed itself, the server has the state Confirmed")

    count = len(s.server.lines)
    s.server.send(f"/offer {s.release(old_path, 4)}")
    await s.status("sequence 4", "state 8", "error -1", start=count)
    s.ok("an older sequence number is refused, although the signature is valid")
    # The same number with other content.
    count = len(s.server.lines)
    s.server.send(f"/offer {s.release(old_path, 5)}")
    await s.status("sequence 5", "state 8", "error -1", start=count)
    s.ok("the same sequence number with another image is refused")

    await s.power_off()
    text = await s.bootloader()
    assert "Image version: v1.1.0" in text and s.slot0(len(new)) == new
    await s.boot()
    s.ok("the confirmed image stays after a restart")

    s.server.send(f"/offer {s.release(bad_path, 6)}")
    await s.reset(400)
    assert "Image version: v1.2.0" in await s.bootloader()
    await s.boot("-fail_test")
    await s.device.expect("local test of the new image failed")
    await s.reset()
    assert "Image version: v1.1.0" in await s.bootloader()
    assert s.slot0(len(new)) == new
    await s.boot()
    await s.device.expect("image version 1.1.0")
    await s.status("sequence 6", "state 7", timeout=2 * SESSION)
    s.ok("an image with a failed local test is reverted, the server has the state RolledBack")


async def trial(s):
    """Review finding: a new image that failed before the stack started was never reverted."""
    old_path, old = s.image("1.0.0")
    new_path, new = s.image("1.1.0", 30000)
    await s.start(first_flash(old))
    await s.device.expect("image version 1.0.0")

    for sequence, option, sign in ((5, ["-hang_start"], "did not confirm itself in 330 s"),
                                   (6, [], "bt_enable: -19, reset")):
        release = s.release(new_path, sequence)
        s.server.send(f"/offer {release}")
        await s.reset(300)
        assert "Image version: v1.1.0" in await s.bootloader()
        assert s.slot0(len(new)) == new
        # The new image runs for its trial and never reaches courier_start.
        text = await s.alone(*option)
        assert "trial boot: the image has 330 s" in text, "the guard did not start"
        assert sign in text and "sys_arch_reboot called" in text, "the device did not reset"
        assert "Image version: v1.0.0" in await s.bootloader()
        assert s.slot0(len(old)) == old
        count = len(s.server.lines)
        await s.boot()
        await s.device.expect("image version 1.0.0")
        await s.status(f"sequence {sequence}", "state 7", "error -5", start=count,
                       timeout=2 * SESSION)
        s.ok("a new image that " + ("hangs before the start" if option else
                                    "cannot start Bluetooth") +
             " resets itself, MCUboot restores the previous image, the server has RolledBack")

    # Control: a confirmed image has no guard. It hangs for the whole hour.
    await s.power_off()
    text = await s.alone("-hang_start")
    assert "the image hangs" in text
    assert "trial boot" not in text and "sys_arch_reboot called" not in text
    s.ok("a confirmed image has no guard")


async def refusal(s):
    old_path, old = s.image("1.0.0")
    new_path, new = s.image("1.1.0", 30000)
    await s.start(first_flash(old))
    foreign = f"{s.dir}/foreign.pem"
    s.tool(s.bin("courier-suit-tool"), "keygen", "--key", foreign)

    s.server.send(f"/offer {s.release(new_path, 5, foreign)}")
    line = await s.status("sequence 5", "state 8", "error ")
    print(f"  {line}")
    assert "error -24" in line
    s.ok("an update with a foreign signature is refused before the transfer")

    # The manifest is genuine, the key for the content is not: the image has other bytes.
    release = s.release(new_path, 5)
    os.chmod(f"{release}/cek.bin", 0o600)
    with open(f"{release}/cek.bin", "wb") as f:
        f.write(secrets.token_bytes(16))
    s.server.send(f"/offer {release}")
    await s.status("sequence 5", "state 8", "error -4", timeout=300)
    assert s.device.process.returncode is None, "the device did not reset"
    s.ok("an image that differs from the signed digest is refused after the transfer")

    s.radio.damage = 3
    s.server.send(f"/offer {s.release(new_path, 6)}")
    await s.reset(500)
    assert s.radio.damaged > 0
    assert "Image version: v1.1.0" in await s.bootloader()
    assert s.slot0(len(new)) == new
    s.ok(f"{s.radio.damaged} frames that the radio changed did no harm: their blocks were refused and loaded again")


async def attack(s):
    _, old = s.image("1.0.0")
    new_path, new = s.image("1.1.0")
    newer_path, newer = s.image("1.2.0")
    await s.start(first_flash(old))

    s.server.send(f"/offer {s.release(new_path, 5)} wait")
    await s.status("sequence 5", "state 4", timeout=300)
    await s.power_off()
    s.change_new_image()
    await s.boot()
    count = len(s.server.lines)
    s.server.send("/activate 5")
    await s.device.expect("is not installed", timeout=2 * SESSION)
    await s.reset()
    assert "Image version: v1.0.0" in await s.bootloader()
    assert s.slot0(len(old)) == old
    await s.boot()
    await s.status("sequence 5", "state 7", start=count, timeout=2 * SESSION)
    s.ok("the device does not activate an image that changed in the memory")

    s.server.send(f"/offer {s.release(newer_path, 6)}")
    await s.reset(500)
    s.change_new_image()
    text = await s.bootloader()
    assert "Image version: v1.0.0" in text and s.slot0(len(old)) == old
    await s.boot()
    await s.status("sequence 6", "state 7", timeout=2 * SESSION)
    s.ok("MCUboot refuses an image that changed after the activation")


async def raspberry_pi(s):
    _, old = s.image("1.0.0")
    new_path, new = s.image("1.1.0")
    await s.start(first_flash(old))
    await s.device.expect("response 2.05")
    line = await s.gateway.expect("ATT_MTU")
    s.ok("session with BlueZ, " + line[line.index("ATT_MTU"):])
    s.server.send("/put interval 10")
    await s.server.expect("response 2.04", timeout=2 * SESSION)
    await s.device.expect("interval 10 s")
    s.ok("request to the device executed")
    s.server.send(f"/offer {s.release(new_path, 5)}")
    await s.reset(900)
    assert "Image version: v1.1.0" in await s.bootloader()
    await s.boot()
    await s.status("sequence 5", "state 6", timeout=2 * SESSION)
    s.ok(f"update with {len(new)} bytes loaded over BlueZ and confirmed")
    count = len(s.gateway.lines)
    s.restart.set()
    await s.gateway.expect("scan started", start=count, timeout=60)
    s.server.send("/get interval")
    await s.server.expect("response 2.05 10", timeout=2 * SESSION)
    s.ok("the gateway continues after a stop and start of bluetoothd")


async def main(o):
    address = "127.0.0.1"
    if o.scenario == "telemetry":
        # This scenario takes the address of the container away, for the offline part.
        own = subprocess.run(["hostname", "-I"], check=True, capture_output=True, text=True)
        address = own.stdout.split()[0]
    s = System(o, address)
    s.gateway = s.server = None
    try:
        await SCENARIOS[o.scenario](s)
        print(f"PASS {o.scenario}: {time.monotonic() - s.t0:.0f} s")
    finally:
        await s.stop()


SCENARIOS = {f.__name__: f for f in (telemetry, update, trial, refusal, attack, raspberry_pi)}

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("--sim", "--mcuboot", "--bin", "--boot-key", "--author-key"):
        p.add_argument(name, required=True)
    p.add_argument("--machine", help="directory with armhf/courier-gateway and vm/")
    p.add_argument("--port", type=int, default=9100)
    p.add_argument("--work")
    p.add_argument("scenario", choices=SCENARIOS)
    asyncio.run(main(p.parse_args()))
