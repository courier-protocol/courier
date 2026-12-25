#!/usr/bin/env python3
"""Radio smoke test of the native_sim device without hardware.

Two virtual Bluetooth controllers (Bumble) share one virtual link. The native_sim binary
attaches to the first one over HCI on TCP (--bt-dev=127.0.0.1:<port>). A Bumble host on the
second one acts as the gateway radio: it scans, checks the Courier advertisement, connects,
enables notifications and waits for the first frame, which must be `info`.

The test provisions the device through its shell: the device creates its own key, and the
test binds it to a server credential that it generates. The key of that credential is a
throwaway test key.

This test covers the Bluetooth port and the provisioning path. It does not run the gateway
state machine. docs/zephyr.md, Section 8 describes the next step.

Usage: smoke.py <path to zephyr.exe> [port]
Exit code 0 on success.
"""
import asyncio
import os
import sys
import tempfile

from bumble.controller import Controller
from bumble.core import UUID, AdvertisingData
from bumble.device import Device, Peer
from bumble.hci import Address
from bumble.link import LocalLink
from bumble.transport import open_transport
from cryptography.hazmat.primitives.asymmetric import ec

PROFILE_L = UUID("c616955a-b6d2-418a-b730-52c9e8818982")
TRANSFER = UUID("6618bec3-cc2b-4b70-a36a-a9809677fdec")
SERVER_NAME = "iot.example.com"
TIMEOUT = 40


def server_credential() -> bytes:
    """A CCS for a fresh P-256 test key: {2: name, 8: {1: {1: 2, 2: h'01', -1: 1, -2: x, -3: y}}}."""
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    x, y = numbers.x.to_bytes(32, "big"), numbers.y.to_bytes(32, "big")
    name = SERVER_NAME.encode()
    assert len(name) < 24
    return (
        bytes([0xA2, 0x02, 0x60 + len(name)]) + name
        + bytes([0x08, 0xA1, 0x01, 0xA5, 0x01, 0x02, 0x02, 0x41, 0x01, 0x20, 0x01])
        + bytes([0x21, 0x58, 0x20]) + x + bytes([0x22, 0x58, 0x20]) + y
    )


class Shell:
    """The shell of the device on stdin and stdout of the process."""

    def __init__(self, process):
        self.process = process
        self.lines = []

    async def pump(self):
        while True:
            line = await self.process.stdout.readline()
            if not line:
                return
            text = line.decode(errors="replace").rstrip()
            self.lines.append(text)
            print("  device|", text)

    async def command(self, text, expect, timeout=15):
        start = len(self.lines)
        self.process.stdin.write(text.encode() + b"\n")
        await self.process.stdin.drain()
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            for line in self.lines[start:]:
                if expect in line:
                    return line
            await asyncio.sleep(0.05)
        raise TimeoutError(f"no '{expect}' after '{text}'")


async def run(exe, port):
    link = LocalLink()
    flash = os.path.join(tempfile.mkdtemp(prefix="courier-smoke-"), "flash.bin")
    async with await open_transport(f"tcp-server:127.0.0.1:{port}") as transport:
        Controller("device", host_source=transport.source, host_sink=transport.sink, link=link,
                   public_address="F0:F1:F2:F3:F4:F5")
        radio = Controller("gateway", link=link, public_address="E0:E1:E2:E3:E4:E5")
        central = Device.with_hci("gateway", Address("E0:E1:E2:E3:E4:E5"), radio, radio)
        await central.power_on()

        process = await asyncio.create_subprocess_exec(
            exe, f"-bt-dev=127.0.0.1:{port}", "-uart_stdinout", f"-flash={flash}", "-flash_erase",
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT)
        shell = Shell(process)
        pump = asyncio.create_task(shell.pump())
        try:
            await shell.command("", "started, static state", timeout=20)

            # 1. Without an identity the device is silent.
            seen = []
            central.on("advertisement", seen.append)
            await central.start_scanning(active=False, filter_duplicates=False)
            await asyncio.sleep(2.5)
            assert not seen, "a device without an identity must not advertise"
            print("ok: no advertisement before provisioning")

            # 2. The device creates its key. Only the credential is printed.
            line = await shell.command("courier provision smoke-1", "courier-registration:1:")
            cred_i = bytes.fromhex(line.split("courier-registration:1:")[1].strip())
            assert cred_i[0] == 0xA2 and 90 < len(cred_i) <= 190, cred_i.hex()
            line = await shell.command("courier provision other", "is not replaced")
            print(f"ok: identity created in the device, CRED_I has {len(cred_i)} bytes")

            # 3. Binding to a server starts the handshake and the advertising.
            cred_r = server_credential()
            await shell.command(f"courier bind {SERVER_NAME} {cred_r.hex()}", "binding 0 to")
            found = asyncio.get_running_loop().create_future()

            def on_advertisement(adv):
                for ad_type, data in adv.data.ad_structures:
                    if ad_type == 0x21 and data[:16] == bytes(PROFILE_L) and not found.done():
                        found.set_result((adv, data[16:]))

            central.on("advertisement", on_advertisement)
            adv, payload = await asyncio.wait_for(found, TIMEOUT)
            assert len(payload) == 10, payload.hex()
            version, data_ready = payload[0] >> 5, payload[0] & 1
            assert version == 1, payload.hex()
            assert data_ready == 1, "the handshake message is queued"
            assert adv.is_connectable
            assert adv.address.address_type == Address.RANDOM_DEVICE_ADDRESS
            assert (bytes(adv.address)[5] >> 6) == 0, "non-resolvable private address"
            assert len(bytes(adv.data)) == 31
            print(f"ok: advertisement of Profile L from {adv.address}, payload {payload.hex()}")
            await central.stop_scanning()

            # 4. Connection, MTU, notifications, first frame.
            connection = await asyncio.wait_for(central.connect(adv.address), TIMEOUT)
            peer = Peer(connection)
            mtu = await peer.request_mtu(247)
            services = await peer.discover_services([PROFILE_L])
            assert len(services) == 1, services
            characteristics = await services[0].discover_characteristics([TRANSFER])
            assert len(characteristics) == 1, characteristics
            transfer = characteristics[0]
            await transfer.discover_descriptors()
            frames = asyncio.Queue()
            await transfer.subscribe(lambda value: frames.put_nowait(bytes(value)))
            first = await asyncio.wait_for(frames.get(), TIMEOUT)
            print(f"ok: connected, ATT_MTU {mtu}, first frame {first.hex()}")
            # MSG frame, entry 254 (info), CBOR map that starts with the version: {0: 1, ...}
            assert first[1] == 254, "the first message is info (entry 254)"
            assert bytes([0x00, 0x01]) in first[:8], "info starts with the Courier version"
            assert SERVER_NAME.encode() in first, "info names the server"
            second = await asyncio.wait_for(frames.get(), TIMEOUT)
            print(f"ok: second frame, {len(second)} bytes (EDHOC message_1 of the handshake)")
            await connection.disconnect()
            await shell.command("courier status", "identity yes")
            print("PASS")
            return 0
        finally:
            process.kill()
            await process.wait()
            pump.cancel()
            try:
                os.remove(flash)
            except OSError:
                pass


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(asyncio.run(run(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 9000)))
