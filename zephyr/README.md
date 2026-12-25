# Courier Zephyr module

Device side of the Courier protocol as a Zephyr module with a C interface.

Experimental. The protocol and this implementation have no cryptographic
review. Do not use the module in a product.

`docs/zephyr.md` explains the design. This file explains the use, the tests
and the measured sizes. State: 2026-12-23.

## Use in an application

Add this repository to the west manifest, or pass its path:

```
west build -b nrf54l15dk/nrf54l15/cpuapp app -- -DZEPHYR_EXTRA_MODULES=<path to courier>
```

The build needs cargo 1.88 or later, the Rust target of the board
(`thumbv8m.main-none-eabihf` for the nRF54L15 with `CONFIG_FPU=y`) and
libclang. The first build downloads the locked crates.

Minimum configuration:

```
CONFIG_COURIER=y
CONFIG_BT=y
CONFIG_BT_PERIPHERAL=y
CONFIG_BT_MAX_CONN=1
CONFIG_BT_L2CAP_TX_MTU=247
CONFIG_BT_BUF_ACL_RX_SIZE=251
CONFIG_BT_BUF_ACL_TX_SIZE=251
```

The board needs a devicetree partition for Courier alone and a
cryptographically secure random number generator. The port takes the node
label `courier_partition` if it exists, and `storage_partition` otherwise. No
other code may write to this partition. A second NVS instance on it makes
confirmed records old or lost after a restart, and the stack can then use a key
and nonce twice. The settings subsystem of Zephyr uses `storage_partition` by
default: the build fails if both have the same partition. Then add a
`courier_partition` (example: `tests/storage/settings.overlay`). The build
cannot detect other users of the partition.

If `courier_start()` fails, reset the device. The sample does that after 10 s.
A second call succeeds only if the storage or the Bluetooth host was not
ready at the first call.

```c
#include <courier/courier.h>

static const struct courier_callbacks callbacks = {.request = on_request};

bt_enable(NULL);
courier_start(&callbacks, NULL);
courier_send(0, COURIER_CODE_POST, "temp", COURIER_FORMAT_TEXT, "21.50", 5, 0, &id);
```

`include/courier/courier.h` documents every function, the threads and the
rules for callbacks. Points that an application must observe:

- The callbacks use the stack of the Courier thread.
- Without a `freshness` callback every request needs a fresh Echo value
  (30 s). Return 0 only for a read without side effect.
- `courier_data_store` returns after the record is durable. Store a setting
  in the `request` callback, before the stack confirms the request.
- The module defines `k_sys_fatal_error_handler`, which resets the device.
  `CONFIG_COURIER_RESET_ON_FATAL_ERROR=n` removes it.

## Sample

`samples/device` sends a value, executes a command and stores a setting.

| Direction | Request | Content |
|-----------|---------|---------|
| Device to server | `POST temp` | Temperature as text, `21.50`. Chip sensor on the nRF54L15, simulated value elsewhere. |
| Server to device | `POST identify` | LED on for 1 to 300 s |
| Server to device | `PUT interval` | 10 to 86400 s between two values, kept across a restart |
| Server to device | `GET interval` | Value in use |

Provisioning in the shell. The device creates its private key and prints
only the public credential.

```
courier provision <serial number>
courier bind <server name> <CRED_R in hex>
courier status
```

`scripts/registration.py` turns the printed line into files for the server
operator.

Developer build and field variant: the shell can bind the device to another
server, and the debug port is open. The sysbuild option
`-DSB_CONFIG_SAMPLE_PRODUCTION=y` selects the field variant. It applies
`production.conf` to the device image and `sysbuild/mcuboot_production.conf`
to MCUboot. Both images then have no console and no log and lock the debug
port. MCUboot has the fault injection hardening of the level "medium".

MCUboot runs first after every reset and sets the debug port in its start
code. A lock in the device image alone leaves the port open until that image
starts. An earlier version of this sample had this defect. The build now
fails if `production.conf` is used without the sysbuild option, and
`scripts/build-nrf54l15.sh` checks the configuration of both images. The
field variant builds. The lock was not tested on hardware: test it with a
debugger that attaches under reset.

## Build and test in a container

`native_sim` needs Linux. The scripts use a Docker container and keep all
tools and build directories in the volume `courier-zephyr-cache`.

```
zephyr/scripts/container.sh <west workspace>                       # start
docker exec courier-zbuild /courier/zephyr/scripts/test-all.sh     # all tests
docker exec courier-zbuild /courier/zephyr/scripts/build-nrf54l15.sh
zephyr/scripts/container.sh --remove
```

| Test | What runs | What it checks |
|------|-----------|----------------|
| `tests/storage` | Storage port on the flash simulator, ztest | Contract, restart, damaged records, full memory. Loss of power at every write block, at every byte and during the repair at the start. Variants: RRAM without erase, flash with erase. |
| `tests/ble_port` | Bluetooth port and Zephyr host with a controller in the test, ztest | Advertising data and parameters, private address, alternation of entries, repetition of a failed start, connection, MTU, notifications |
| `tests/interface` | Complete module with the same controller, ztest | Return values of the C interface, calls from a callback, content of the advertisement, queue limit, random frames, overflow of the event queue |
| `tests/power_cut` | Complete stack without a radio | The process ends at every 16-byte line of the first life, and in chains of 30 random cuts. Identity, binding, records, messages and EID counter stay consistent. |
| `scripts/radio/smoke.py` | Sample with two virtual controllers (Bumble) | Provisioning in the shell, advertisement, connection, first frames |
| `scripts/radio/e2e.py` | Sample against the gateway and server code of this repository | Handshake, value, setting, command, restart with the same state |
| `scripts/radio/smoke.py`, 32 bit | Sample for Raspberry Pi OS 11 (glibc 2.31) under `qemu-arm` | The same as the first smoke test |
| `scripts/system-test.sh` | Sample and MCUboot against the programs `courier-gateway` and `courier-server` | Four scenarios, `docs/zephyr.md` 8.2: telemetry, update, refusal, attack |
| `tests/stack` | Module on a Cortex-M33 in QEMU against the same gateway and server | Stack use of every thread, up to a complete firmware transfer |

`scripts/ci-zephyr.sh <west workspace>` in the root of the repository starts the
container, runs all of these tests, builds the nRF54L15 images and the
gateway for the Raspberry Pi, tests the gateway in an emulated machine and
removes the container. It is the command for continuous integration.

The gateway and the server of `e2e.py` and `tests/stack` are in one process
(`crates/courier-zephyr/examples/peer.rs`). They use no TLS and no network.

## Bootloader

`build-nrf54l15.sh` builds the sample and MCUboot with sysbuild: Ed25519,
swap using offset, check of the image at every start, no lower version.
Without `BOOT_KEY` the script creates a test key in the build directory. It
never uses the development key of MCUboot, whose private part is public.

## Firmware update

`CONFIG_COURIER_FW_UPDATE=y` adds the update. The sample needs the overlay
`update.conf` and two values:

| Option | Content |
|--------|---------|
| `CONFIG_SAMPLE_AUTHOR_KEY` | Public key of the author, from `courier-suit-tool public` |
| `CONFIG_SAMPLE_FW_SEQUENCE` | Sequence number of this image. The manifest of the release has the same number. |

The version of the image (`samples/device/VERSION`) must also increase:
MCUboot refuses a lower version.

```
cargo build -p courier-suit --features author             # target/debug/courier-suit-tool
courier-suit-tool keygen --key author.pem                 # once, keep it offline
courier-suit-tool public --key author.pem                 # for CONFIG_SAMPLE_AUTHOR_KEY

# In the container, with a higher VERSION. BOOT_KEY is the key of the MCUboot on the device.
BOOT_KEY=<key.pem> build-nrf54l15.sh -Ddevice_EXTRA_CONF_FILE=update.conf \
    "-Ddevice_CONFIG_SAMPLE_AUTHOR_KEY=\"<public key>\"" -Ddevice_CONFIG_SAMPLE_FW_SEQUENCE=2

# Signs the manifest and encrypts the image. The identifiers are the defaults of the sample.
courier-suit-tool release --key author.pem --image zephyr.signed.bin --sequence 2 \
    --vendor 0e4c8a7ab1d24f0d9f3de9c1a5b76210 --class 5d1f3b2c6a7848e2a0b94c1d8e7f6031 \
    --out release-2
```

`build-nrf54l15-all.sh` uses `/cache/build/boot-key.pem` and
`/cache/build/author.pem` in the container. A release for its images needs
these two keys.

`courier-suit-tool` keeps the key in a file and is for tests. The server
program of the demo sends a release directory with `/offer DIR`.

After the start of a new image the application calls
`courier_fw_trial_pending()`, runs its local test and reports it with
`courier_fw_trial_result()`. `samples/device/src/update.c` shows it. A
confirmed image cannot be reverted. An error that the local test does not
find needs a new release with a higher number.

A new image has `CONFIG_COURIER_FW_TRIAL_TIMEOUT_S` (300 s) for the test.
The Courier thread counts this time from `courier_start()` and then records a
failed test. A second timer starts before `main()` if MCUboot runs the image
for a trial. It resets the device after 330 s, also if `courier_start()` never
ran. MCUboot restores the previous image at that reset. With
`CONFIG_COURIER_FW_TRIAL_WATCHDOG` the watchdog of the alias `watchdog0`
resets the device after 360 s if the kernel hangs. The option is on for Nordic
chips if the watchdog node is enabled, as in the sample for the nRF54L15 DK.
It did not run on hardware. Confirm the image only with
`courier_fw_trial_result()`: the timers do not see another confirmation. An
application that fails before `courier_start()` should reset, as the sample
does.

## Flash

`scripts/build-nrf54l15-all.sh` writes three variants to
`target/nrf54l15/{dev,update,production-test-key}`. Each has `mcuboot.hex`
and `device.hex`. They are signed with a test key, also the field variant: its
directory name says so, and it is no product image. Use `update` for the first
test.
Commands for one connected nRF54L15 DK, run in the directory of the variant:

```
nrfutil device recover                                     # erases the chip and all keys on it
nrfutil device program --firmware mcuboot.hex
nrfutil device program --firmware device.hex --options chip_erase_mode=ERASE_NONE
nrfutil device reset
```

`recover` deletes the identity and the bindings of the device. To replace
only the image, run the third and the fourth command. Without the option
`ERASE_NONE` nrfutil erases the whole chip. With probe-rs:

```
probe-rs download --chip nRF54L15 --binary-format hex mcuboot.hex
probe-rs download --chip nRF54L15 --binary-format hex device.hex
probe-rs reset --chip nRF54L15
```

The console is the second serial port of the DK, 115200 baud. The commands
did not run: no DK was connected. `production-test-key` locks the debug port.
Only `recover` opens it again, and it erases the chip.

## Storage

One record is one NVS entry with a CRC-32. The port used ZMS first. ZMS in
Zephyr up to 4.5.1 can lose a confirmed write if the power fails while it
changes the sector on a memory without erase
(zephyrproject-rtos/zephyr issue 121616, open on 2026-12-23). The tests
found the loss. NVS passes the same tests.

NVS erases a sector of the RRAM by writing it. Wear under the write pattern
of the stack is not measured.

## Sizes

nRF54L15 DK, application core, Zephyr 4.4.99 (`df244464c2b6`), SDK 1.0.1,
optimization for size. Values of the linker, not of a device.

| Image | Flash | RAM |
|-------|-------|-----|
| `dev`: sample with shell and log | 356556 bytes | 84532 bytes |
| `update`: `dev` with firmware update | 410712 bytes | 93668 bytes |
| `production-test-key`: firmware update, no shell, no log | 347072 bytes | 85252 bytes |
| MCUboot | 40820 of 63488 bytes | 17272 bytes |
| MCUboot of the field variant: no log, fault injection hardening | 38140 of 63488 bytes | 17264 bytes |

The signed images have 356700, 410856 and 347216 bytes.

A slot has 712 KB. In the first image the Rust library takes about 172 KB of
flash and 11.1 KB of static RAM, all of it in `.bss`. The RAM values include
the stack of the Courier thread.

Stack of the Courier thread, measured with `tests/stack` in QEMU (Cortex-M33
without FPU). High-water mark in bytes after each step:

| Build | Start | Identity | Binding | Handshake | Uplink, command |
|-------|-------|----------|---------|-----------|-----------------|
| Optimization for size | 17756 | 22412 | 22412 | 22412 | 22412 |
| Optimization for speed | 15644 | 20132 | 20132 | 23288 | 23288 |
| Size, with `CONFIG_COURIER_FW_UPDATE` | 20804 | 25484 | 25484 | 25484 | 25484 |

`CONFIG_COURIER_THREAD_STACK_SIZE` is 28672 bytes, or 32768 bytes with
firmware update. With firmware update the measurement includes a SUIT manifest, a blob
transfer with decryption and the hand-over to MCUboot. They stay below the
peak of the identity step. The measurement does not include a key update, a
claim or the FPU registers. The earlier default
of 16384 bytes was too small: a device would reset at every start. QEMU says nothing about computing time.

## Known limits

- Nothing ran on an nRF54L15. The images link.
- Keys are in the storage partition in plaintext. A reader of the memory can
  clone the device. A deleted key stays readable until NVS erases its sector.
- NVS protects an allocation table entry with 8 bits. If an entry becomes
  invalid later, NVS returns the record before it, and the port cannot
  detect that.
- A confirmed image cannot be reverted. The device refuses an offer that asks
  for a server check after the trial boot (error -9).
- A cut of the power during a block write to slot 1, during the hand-over to
  MCUboot or during the swap is not tested.
- The application interface has no blob transfer and no factory reset.
- On `native_sim` the Bluetooth addresses come from a seeded generator and
  repeat after a restart. Keys use the random numbers of the host.
- After repeated panics the device resets without a pause.
