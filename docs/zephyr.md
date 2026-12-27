# Courier on Zephyr: device stack

State: 2026-12-23. This document describes the design of the Zephyr device
stack, the decisions behind it and the state of the code. Section numbers
without a document name refer to this document. `spec.md` is the protocol
specification, `ARCHITECTURE.md` describes the Rust crates.

This document is a record of 2026-12-23. The module was then in the directory
`zephyr/` of this repository. On 2026-12-25 the directory was removed. Paths
below `zephyr/` in this document name files of the commit `f82f636`. The
present code is in two repositories:

- `courier-zephyr`, the Courier library for Zephyr: API, Bluetooth, storage,
  verification of a firmware image
- `dovecave-zephyr-sdk`, the Dovecave SDK: flash slots, MCUboot, trial boot,
  watchdog, crash reports

The script `scripts/ci-zephyr.sh` and the test of the gateway in an emulated
Raspberry Pi (Section 8.4) were removed with the directory. Both repositories
have their own script `scripts/ci.sh`.

The stack is experimental. The protocol and the implementation have no
cryptographic review (`issues.md`, R-01). Do not use it in a product.

What exists today:

| Part | State |
|------|-------|
| Rust library with C interface (`crates/courier-zephyr`) | Builds for the host and for 3 device targets. Host tests pass. |
| Zephyr module (`zephyr/`) with ports and public C API | Builds for `native_sim` (64-bit arm64, 32-bit ARMv7) and for `nrf54l15dk/nrf54l15/cpuapp` with MCUboot. |
| System test without hardware (`zephyr/scripts/system-test.sh`) | The sample on `native_sim` runs against the gateway program and the server program over a virtual Bluetooth link and HTTPS. Section 8.2. |
| SUIT processor (`crates/courier-suit`) | Implemented for one manifest structure (Section 7.3). No cryptographic review. |
| Firmware storage and MCUboot hand-over (`zephyr/src/ota.c`) | Implemented. MCUboot swaps and reverts the image as a `native_sim` program. Not run on hardware. |
| Gateway for the Raspberry Pi (`deploy/raspberry-pi`) | Built for 32 and 64 bit. The 32-bit program ran in an emulated machine with BlueZ 5.55. Not run on a Raspberry Pi. |
| Hardware | Nothing ran on an nRF54L15. |

Section 10 lists every command that ran and its result.

## 1. Decisions

| # | Topic | Decision | Reason |
|---|-------|----------|--------|
| D1 | Rust in Zephyr | A `no_std` Rust crate with a C interface, built by cargo as a static library and linked by the Zephyr module. Not `zephyr-lang-rust`. | Works with applications written in C. Needs no extra Zephyr module. Section 2. |
| D2 | Where the stack runs | One thread of the module runs all Rust code. API functions hand their work to this thread. | One stack size for EDHOC and P-256. No Rust code on application threads. Section 4. |
| D3 | Storage | NVS. One record of the stack is one NVS entry with a CRC-32. | The first version used ZMS. ZMS lost confirmed writes in the power-loss tests. NVS passes them. Section 5.2. |
| D4 | BLE address | Non-resolvable private address through `BT_LE_ADV_OPT_USE_NRPA`. No SMP. | `spec.md` 3.3 permits it. No pairing code in the image, no IRK. Section 5.1. |
| D5 | Advertising with several entries | Legacy advertising. A work item changes the data once per interval. Controller advertising sets are an option for later. | Works with every controller, also with the virtual controller of the tests. |
| D6 | Random numbers | `sys_csrand_get` on hardware. On `native_sim` the random numbers of the host (`getrandom`). A failure resets the device. | The entropy driver of `native_sim` is a seeded test generator. |
| D7 | Key protection | First step: keys in NVS in plaintext, debug port locked in production builds. Target: static key in the KMU, used through PSA Crypto. The target needs changes in the security layer. | `lakers` and `liboscore` take keys as bytes. Section 6. |
| D8 | Update | The application verifies the SUIT manifest before it fetches anything. MCUboot verifies the installed image again, with its own key, and reverts a failed trial boot. | Two independent checks. A server cannot install firmware that the author did not sign. Section 7. |
| D9 | SUIT profile | One fixed manifest structure. Everything else is rejected. Section 7.3. | A processor for one structure is small and has no interpreter. |
| D10 | Radio in tests | Two virtual controllers of Bumble on one virtual link. `native_sim` attaches over HCI on TCP. | Runs in a container without kernel modules. The same binary accepts `--bt-dev=hciN`. Section 8. |
| D11 | Provisioning | The device creates its key pair. Shell commands print the public credential. A script writes the registration files. | `spec.md` 8.1. Section 9. |
| D12 | Panic | `panic = "abort"`. The handler calls `courier_port_fatal`, which resets. The module also resets after a fatal error of the kernel. | A halted device stays silent until the power is removed. |

## 2. Rust in a Zephyr application

### 2.1 Options

| | Static library with C interface | `zephyr-lang-rust` |
|---|---|---|
| Application language | C (or anything that links C) | Rust (`rustapp` crate with `rust_main`) |
| Extra Zephyr module | None | `zephyr-lang-rust` in the west manifest. The workspace used for this work does not have it. |
| Who owns the kernel objects | C code of the module: thread, queues, Bluetooth host, NVS | Rust bindings generated from the Zephyr headers of the build |
| `unsafe` code | One small crate at the C boundary | In the bindings and in the application |
| Build | `cargo rustc --crate-type staticlib`, one imported library in CMake | Cargo driven by the module, bindgen over all Zephyr headers |
| Targets | Every target of rustc that matches the ABI of the board | Same |

Decision D1: static library. The protocol crates do no I/O and already
take all platform services through traits. A C boundary with 13 imported
and 12 exported functions is enough. An application developer sees only
`courier/courier.h`.

### 2.2 Build

`zephyr/CMakeLists.txt` selects the Rust target and calls
`zephyr/scripts/build-rust-lib.sh`:

```
cargo rustc --locked -p courier-zephyr --lib --crate-type staticlib --release \
    --target <T> --target-dir <build>/courier-rust \
    --features "panic-handler <blob|fw-update>" \
    --config 'profile.release.panic="abort"' ...
```

- The build runs in the workspace of this repository. Cargo therefore
  applies the profile entries of the root `Cargo.toml`. `lakers-shared`
  is built without overflow checks, as `ARCHITECTURE.md` 4.2, defect 7
  requires. A product needs no copy of these entries for the firmware.
- `--locked` uses the `Cargo.lock` of the repository.
- The C compiler and the architecture flags of the Zephyr build go to
  cc-rs (`CC_<T>`, `CFLAGS_<T>`) for the C part of `liboscore`. bindgen
  gets the include directories of the toolchain
  (`BINDGEN_EXTRA_CLANG_ARGS_<T>`).
- `liboscore` defines the C symbols `abort` and `assert`. Zephyr defines
  `abort` too. The build makes both symbols of the library weak with
  `objcopy --weaken-symbol`. The definition of the C library then wins.

Targets:

| Board | Condition | Rust target |
|-------|-----------|-------------|
| `native_sim/native/64` on Linux arm64 | | `aarch64-unknown-linux-gnu` |
| `native_sim/native/64` on Linux x86_64 | | `x86_64-unknown-linux-gnu` |
| `native_sim` (32-bit) on or for 32-bit ARM Linux | | `armv7-unknown-linux-gnueabihf` |
| `native_sim` (32-bit) on x86 | | `i686-unknown-linux-gnu` |
| nRF54L15 application core (Cortex-M33) | `CONFIG_FPU=y`, hard-float ABI | `thumbv8m.main-none-eabihf` |
| nRF54L15 application core | no FPU or soft-float ABI | `thumbv8m.main-none-eabi` |
| Cortex-M4 and M7 | as above | `thumbv7em-none-eabihf`, `thumbv7em-none-eabi` |

The float ABI of the Rust target must equal the ABI of the C objects.
The sample sets `CONFIG_FPU=y` for the nRF54L15 DK.

Build requirements: cargo, rustc 1.89 or later with the target installed,
libclang (bindgen), and the C compiler of the Zephyr build.

## 3. Layers and files

```
application (C)                       zephyr/include/courier/courier.h
---------------------------------------------------------------------------
zephyr/src/courier.c                  thread, event queue, public API, callbacks
zephyr/src/port_ble.c                 Bluetooth host: advertising, GATT, connection
zephyr/src/port_storage_nvs.c         NVS
zephyr/src/port_random.c, _host.c     CSPRNG
zephyr/src/port_fatal.c               reset after a panic or a fatal error
zephyr/src/ota.c                      image storage, MCUboot
zephyr/src/shell.c                    provisioning and status
---------------------------------------------------------------------------   C boundary:
crates/courier-zephyr                 courier_rs_* (exported), courier_port_* (imported)
  api.rs, port.rs, instance.rs        zephyr/include/courier/courier_rs.h
  app.rs                              Application trait -> callbacks
  image.rs                            decryption and digest of an image
crates/courier-suit                   SUIT manifest processor
crates/courier-device, -security, -core     unchanged protocol code
```

`courier-zephyr` is the only crate of the project with `unsafe` code. The
lint is `deny`, and three modules allow it: `port` (calls of C functions),
`instance` (the static cell) and `api` (pointers from C become slices).
Every block has a `SAFETY:` comment. Clippy enforces that with
`undocumented_unsafe_blocks = "deny"`. `app.rs` has no `unsafe` code.

Additive changes in `courier-device`: `Device::credential()` returns `CRED_I`;
`Application::fw_image_max` and `Application::fw_new_image_runs` with defaults
(Section 7.2); the feature `suit` with `fw_verify_suit`.

### 3.1 File ownership

| Owner | Files |
|-------|-------|
| S (SUIT processor) | `crates/courier-suit/**`. Test vectors below `crates/courier-suit/tests/`. |
| Z (Zephyr module) | `crates/courier-zephyr/**`, `zephyr/**`. |
| Architect | `docs/zephyr.md`, `ARCHITECTURE.md`, `README.md`, root `Cargo.toml`, `Cargo.lock`. |

S and Z do not edit each other's files. The contract between them is the
public interface of `courier-suit` (Section 7.4). A change of that
interface, of the root `Cargo.toml` or of another crate goes through the
architect. S adds dependencies in `crates/courier-suit/Cargo.toml` only
from `[workspace.dependencies]`. Section 11 lists the work per owner.

## 4. C API

### 4.1 Functions

`zephyr/include/courier/courier.h`:

| Function | Purpose |
|----------|---------|
| `courier_start(callbacks, user_data)` | Mounts the storage, registers the GATT service, starts the thread, restores the state. Call once after `bt_enable()`. |
| `courier_send(binding, code, path, format, payload, len, lifetime_s, &id)` | Queues a request for the server. The message is in non-volatile storage when the function returns. |
| `courier_status_get(&status)` | Identity, bindings, active contexts, state, connection budget. |
| `courier_identity_create(subject, claim_code)` | The device creates its key pair and `CRED_I`. Returns `-EALREADY` if an identity exists. |
| `courier_credential_get(out, cap)` | Copies `CRED_I` (public). |
| `courier_bind(server_name, cred_r, len)` | Creates a binding from the name and the credential of a server. |
| `courier_claim_action()` | Opens the local claim window (`spec.md` 8.7). |
| `courier_fw_trust_set(&trust)` | Sets vendor identifier, class identifier and author keys. With `CONFIG_COURIER_FW_UPDATE`. |
| `courier_fw_trial_pending()` | True if the running image is in trial and waits for the local test. |
| `courier_fw_trial_result(passed)` | Reports the local test. `true` confirms the image to MCUboot and then to the stack. `false` resets the device, and MCUboot reverts. A timer that starts before `main()` resets an image in trial 30 s after that time, also if `courier_start()` never ran (`zephyr/README.md`). Without a result the device resets after `CONFIG_COURIER_FW_TRIAL_TIMEOUT_S` (300 s). |
| `courier_fw_sequence_set(sequence)` | States the sequence number of the running image. The first image of a device needs it: it did not arrive with a manifest. A lower number than the stored one has no effect. |
| `courier_fw_state(...)` | State of the update, for display. The last four functions need `CONFIG_COURIER_FW_UPDATE`. |

Callbacks (`struct courier_callbacks`, every member optional):

| Callback | When |
|----------|------|
| `freshness(request)` | Before a request is executed. Returns the Echo lifetime in seconds that the resource needs, or 0 (`spec.md` 5.5). Without the callback every request is treated as an action (30 s). |
| `request(request, response)` | Executes a verified request. At most once per request, also across a power loss. Without the callback the answer is 4.04. |
| `uplink_done(id, status, code, payload, len)` | A verified response arrived, or the uplink expired. |
| `binding_event(binding, event)` | Created, context active, deleted. |

A request and a response carry the Uri-Path as text (`"a/b"`), the
Content-Format and the payload. The stack builds and parses the CoAP
options. Other options are not offered to the application.

Return values are negative errno values. The mapping from the values of
the Rust library is in `courier.c`, function `to_errno`.

### 4.2 Threads

- The module has one thread, `courier`. All Rust code runs in it: the
  state machine, EDHOC, OSCORE and the storage writes.
- An API function may be called from any other thread, not from an
  interrupt handler. It hands a function pointer to the Courier thread and
  waits for the result. One caller at a time (mutex). The function blocks
  while the thread handles an event. The worst case is one EDHOC step,
  estimated at about 1 s on a Cortex-M33 without acceleration. Not measured.
- Callbacks run in the Courier thread. A callback must return within a few
  milliseconds. A callback must not call the API. Such a call returns
  `-EBUSY` (`k_current_get()` equals the Courier thread).
- Callbacks of the Bluetooth host copy their data into a message queue and
  return. They never call the Rust library. If the queue is full, the
  callback waits up to 2 s, which slows the sender. A unit of a blob has more
  frames than the queue has entries. After 2 s the thread ends the
  connection. The session rules of the protocol then repeat
  the messages.
- The Rust library has its own guard: an atomic flag that admits one call.
  A second call that arrives while a call runs returns `E_BUSY` and has no
  effect. The guard keeps the library sound if C code breaks the rules
  above. A host test covers it.

### 4.3 Memory

No heap. All sizes are fixed at build time.

| Item | Size | Source |
|------|------|--------|
| Static state of the Rust library | About 11 KB, in `.bss` | `courier_rs_instance_size()`, printed at start |
| Thread stack | `CONFIG_COURIER_THREAD_STACK_SIZE`: 28672 bytes, 32768 bytes with firmware update | Measured with `zephyr/tests/stack` in QEMU |
| Event queue | `CONFIG_COURIER_EVENT_QUEUE_SIZE` (12) entries of `CONFIG_COURIER_ATT_VALUE_MAX` (244) + 6 bytes | |
| Storage scratch buffer | 1285 bytes | Largest record plus CRC |
| Body buffer for `courier_send` | 512 bytes | |

`zephyr/README.md`, "Sizes", has the size of the images and the stack use
per step. The FPU registers and the callbacks of an application are not in
the measurement.

### 4.4 The Rust boundary

`zephyr/include/courier/courier_rs.h` and `crates/courier-zephyr/src/{api,port}.rs`
must stay equal. Rules:

- Every pointer is checked for null and turned into a slice at the
  boundary. A pointer with length 0 may be null.
- The library keeps no pointer after a call.
- Shared structures are `repr(C)` with explicit padding fields.
- `courier_rs_abi_version()` must equal `COURIER_RS_ABI_VERSION`.
  `courier_start` checks it.

`zephyr/src/abi_check.c` compares sizes and offsets of the C structures at
build time. The version of the interface is 2.

## 5. Ports of the driver traits

### 5.1 Bluetooth peripheral (`port_ble.c`)

| Trait function | Zephyr host |
|----------------|-------------|
| `advertise(sets)` | Parses the raw advertising data into `struct bt_data` fields. `bt_le_adv_start` with `BT_LE_ADV_OPT_USE_NRPA`, plus `BT_LE_ADV_OPT_CONN` for a connectable set. Interval min = max = the interval of the set. An empty list calls `bt_le_adv_stop`. |
| several sets | A delayable work item calls `bt_le_adv_update_data` once per interval and so alternates the entries (`spec.md` 4.1). |
| `rotate_address()` | Returns success if advertising is stopped and no connection exists. The host creates a new non-resolvable private address at the next start. |
| `notify(frame)` | `bt_gatt_notify` on the Courier Transfer characteristic. |
| `disconnect()` | `bt_conn_disconnect`. |

Events to the state machine:

| Event | Source |
|-------|--------|
| `Connected`, `Disconnected` | `BT_CONN_CB_DEFINE`, peripheral role only, one connection |
| `NotificationsEnabled { att_mtu }` | CCC changed to notify, with `bt_gatt_get_mtu` |
| `MtuChanged` | `bt_gatt_cb.att_mtu_updated` |
| `Frame` | Write Without Response on the characteristic |
| `Tick` | The thread sleeps until `courier_rs_next_deadline` |

The GATT service uses the UUIDs of Profile L. The characteristic needs no
encryption (`spec.md` 4.2). `CONFIG_BT_SMP` is off in the sample: the image
contains no pairing code.

Address change and EID. `spec.md` 3.3 requires that the address changes
when `n` changes. With `BT_LE_ADV_OPT_USE_NRPA` the host creates a new
address at every `bt_le_adv_start`. The state machine stops advertising,
calls `rotate_address` and starts again when `n` changes, so the rule
holds. The address also changes after each connection and at each change
between connectable and non-connectable advertising. That is more often
than required and does not link EIDs.

Open points of this port:

1. The address bytes come from `bt_rand`. On `native_sim` this is the
   controller or the seeded test generator, not the random numbers of the
   host. The addresses of a `native_sim` device are therefore predictable.
   Keys are not affected (Section 5.3).
2. The alternation of entries is timed by the host, not by advertising
   events. Two entries can each miss or repeat an event. A controller with
   advertising sets (extended advertising commands with legacy PDUs) removes
   this and also permits one address per entry (`issues.md`, R-04).
3. A connectable start while a connection exists is skipped. The state
   machine advertises again after the disconnect.
4. Profile S has no UUID (`spec.md` 10). The port registers only Profile L.
5. Flow control for notifications: `bt_gatt_notify` blocks the Courier
   thread while the host has no buffer. Not tested under load.
6. The radio test covers one entry. Two entries (recovery) did not run.

### 5.2 Storage (`port_storage_nvs.c`)

The traits require: `store` replaces a record atomically and returns after
the data is durable. A missing record is reported as missing, a damaged
record as an error.

- One record is one NVS entry. NVS ID = `(area << 12) | id`. The port rejects
  an area above 14 and an identifier of 4096 and above.
- An entry holds a CRC-32 and the record. The CRC covers the NVS ID and the
  record.
- NVS writes the data and then the allocation table entry. After a power
  loss the newest valid entry counts: the old record or the new record.
- A damaged record is an error. The stack then does not treat lost state as
  fresh state.

Why NVS and not ZMS: ZMS in Zephyr up to 4.5.1 can lose a confirmed write if
the power fails while it changes the sector on a memory without erase, such
as the RRAM of the nRF54L15 (zephyrproject-rtos/zephyr issue 121616). A lost
index reservation makes the stack use a key and a nonce twice. The tests in
`zephyr/tests/storage` found the loss.

The port refuses a build with `CONFIG_SOC_FLASH_NRF_THROTTLING`. With this
option the RRAM driver returns before it commits its write buffer.

Open points:

1. The wear and the garbage collection time of the 36 KB partition under the
   write pattern of the stack are not measured.
2. NVS protects an allocation table entry with 8 bits. If an entry becomes
   invalid later, NVS returns the record before it. The port cannot detect
   that.
3. Records are not encrypted (Section 6). A deleted key stays readable until
   NVS erases its sector.

### 5.3 Random numbers (`port_random.c`, `port_random_host.c`)

| Platform | Source |
|----------|--------|
| nRF54L15, upstream Zephyr | `sys_csrand_get`. The entropy driver is `entropy_nrf_cracen.c`: the CTR_DRBG of CRACEN through nrfx. The build fails without `CONFIG_CSPRNG_ENABLED`. |
| `native_sim` | `getrandom()` of the host, in a file built in the runner context. |
| `native_sim` with `CONFIG_COURIER_INSECURE_TEST_RNG` | The seeded test generator. Predictable. The build prints a warning. |

A failure of the generator returns an error to the Rust library. The
library then calls `courier_port_fatal`. `rand_core` 0.6 gives `fill_bytes`
no error path, and a device must not continue with weak random numbers.

### 5.4 Time

`k_uptime_get()` in milliseconds, passed with every call. The Rust library
reads no clock. The value starts at 0 after a reset, which `Event::Boot`
expects. Retention times count time of operation (`ARCHITECTURE.md`, gap 18).

### 5.5 Fatal errors (`port_fatal.c`)

- A Rust panic calls the panic handler of `courier-zephyr`, which calls
  `courier_port_fatal`: log flush, `sys_reboot(SYS_REBOOT_COLD)`. The
  handler formats no message.
- `CONFIG_COURIER_RESET_ON_FATAL_ERROR` (default y) defines
  `k_sys_fatal_error_handler` with the same behaviour. The default handler
  of Zephyr halts.
- State in storage is consistent at every write. The state machine restores
  from storage after the reset.
- On `native_sim` a reset ends the process.

Not covered: a reset loop. A defect that panics at every boot keeps the
device silent and drains the battery. A product needs a boot counter with a
back-off.

## 6. Key protection on the nRF54L15

### 6.1 What the stack holds

| Secret | Lifetime | Where today |
|--------|----------|-------------|
| Static P-256 private key (EDHOC) | Life of the device | NVS, area 1, plaintext |
| Context sets: `PRK_exporter`-derived keys, `K_eid` | Until the next key update (30 days) | NVS, area 4, plaintext |
| Handshake session (ephemeral key) | Up to 72 h | NVS, area 5, plaintext |
| Content key of a firmware image | One update | NVS, plaintext |

A party that reads the flash memory can clone the device.

### 6.2 What the platform offers

Checked in the local trees on 2026-12-23: Zephyr `df244464c2b6` (4.4.99,
2026-06-08) and nRF Connect SDK 3.3.0.

| Mechanism | Upstream Zephyr | nRF Connect SDK 3.3.0 |
|-----------|-----------------|------------------------|
| CRACEN random numbers | Yes (`entropy_nrf_cracen.c`) | Yes, through PSA |
| PSA Crypto with CRACEN acceleration | No. PSA Crypto is Mbed TLS / TF-PSA-Crypto in software. | Yes (`nrf_security`, CRACEN driver) |
| KMU: keys that the CPU cannot read | No driver | Yes (`PSA_NEED_CRACEN_KMU_DRIVER`). The documentation lists P-256 key pairs with ECDSA and ECDH usage. |
| TF-M | Board target `nrf54l15dk/nrf54l15/cpuapp/ns` and a TF-M platform exist | Supported |
| Encrypted storage | `secure_storage` subsystem (PSA ITS with an AEAD transform). The key provider must be chosen. The default provider derives the key from the device ID and is not a protection against a flash reader. | `trusted_storage` and `secure_storage` with a key from the KMU or a hardware unique key |
| Debug port lock | `CONFIG_NRF_APPROTECT_LOCK`, `CONFIG_NRF_SECURE_APPROTECT_LOCK`. The default for the nRF54L15 is `NRF_APPROTECT_DISABLE`: the debug port is open. | Same options |

Not verified on hardware. The table states what the source trees contain.

### 6.3 What `lakers` and `liboscore` cannot use

- `lakers` 0.8.0 calls `Crypto::p256_ecdh(private_key: &[u8; 32], ..)`.
  The static key and the ephemeral key enter as bytes. A key that stays
  inside the KMU has no bytes. crates.io has no PSA back end for
  `lakers` 0.8.0.
- `courier-security` stores the private key through the `Storage` trait
  (`StaticKey::private_bytes`) and restores it with `from_private`.
- `liboscore` takes AES-CCM keys as bytes and runs RustCrypto AES in
  software. The keys are session keys, derived for each message from the
  context set in storage.
- `p256` 0.13.2 has the open advisory RUSTSEC-2026-0387 in `crypto-bigint`
  (`ARCHITECTURE.md` 4.2, defect 10). A hardware ECDH would remove the
  software scalar multiplication with the static key.

### 6.4 Steps

| Step | Content | Needs | State |
|------|---------|-------|-------|
| K0 | Keys in NVS in plaintext. Debug port open. | Nothing | Today. Development only. |
| K1 | Production build locks the debug port: `CONFIG_NRF_APPROTECT_LOCK=y`, `CONFIG_NRF_SECURE_APPROTECT_LOCK=y`. MCUboot verifies the image. | sysbuild option `SB_CONFIG_SAMPLE_PRODUCTION=y` of the sample. It applies `production.conf` to the device image and `sysbuild/mcuboot_production.conf` to MCUboot. Both images need the lock: MCUboot runs first after a reset, and its start code opens the port if it has no lock. A review found that the first version locked the device image only. The build now refuses that, and the build script checks both configurations. | Written. It builds. Not run on hardware: an attach under reset must fail. |
| K2 | Areas 1, 4 and 5 go to PSA ITS (`psa_its_set`) instead of NVS. With TF-M the secure side stores them. Without TF-M the `secure_storage` subsystem encrypts them with a key that the application cannot export. | A second storage back end behind the same port functions. A check that `psa_its_set` is atomic and durable on this platform. | Not started. |
| K3 | The static key is created in the KMU and never leaves it. EDHOC calls `psa_raw_key_agreement` with a key identifier. | nRF Connect SDK. A `lakers` crypto back end that treats the static key as a handle. An opaque variant of `StaticKey` in `courier-security`. A port function `courier_port_ecdh_static`. | Not started. Needs changes outside the Zephyr module. |
| K4 | AES-CCM of OSCORE through PSA with CRACEN | A PSA crypto back end for `liboscore` | Not planned. The gain is small: the keys are derived per message from a secret that K2 protects at rest. |

### 6.5 The remaining gap

- With K0 and K1: every secret is in plaintext in the RRAM. The debug lock
  is the only barrier. An attacker with a fault injection or a chip-off
  read clones the device.
- With K2: secrets at rest are encrypted. They are in plaintext in RAM
  while the stack uses them. Without TF-M, a defect in any code of the
  image can read them.
- With K3: the long-term key cannot be read by the CPU. The context sets
  still pass through RAM. An attacker with code execution can use the key
  for ECDH while he controls the device, but cannot take it away.
- A contract that requires "the static key in the KMU through PSA Crypto"
  is not met by this revision. It needs K3.
- Side channels of the software P-256 and AES implementations are not
  evaluated.

## 7. Firmware update

### 7.1 State of the standards and of MCUboot

Checked on 2026-12-23 at datatracker.ietf.org:

| Document | Revision | State |
|----------|----------|-------|
| draft-ietf-suit-manifest | 38, dated 2026-11-04 | IESG state "RFC Ed Queue", RFC Editor state "In Progress". No RFC number. |
| draft-ietf-suit-mti | 23 | Same |
| draft-ietf-suit-firmware-encryption | 26 | Same. Not used by this profile. |
| draft-ietf-suit-trust-domains, -update-management, -report | 12, 17, 23 | Same. Not used. |

The profile is therefore not stable (`issues.md`, R-13). The code points
in Section 7.3 are copied from the CDDL of draft 38.

MCUboot in the Zephyr workspace used for this work: version 2.4.0, commit
`511dc9e28f22` of 2026-05-26.

| Topic | State for the nRF54L15 DK |
|-------|---------------------------|
| Board support | `boot/zephyr/boards/nrf54l15dk_nrf54l15_cpuapp.conf` exists. The devicetree has `boot_partition` (62 KB), `slot0_partition` and `slot1_partition` (712 KB each) and `storage_partition` (36 KB). |
| Signature | Default `BOOT_SIGNATURE_TYPE_ED25519` for this SoC. ECDSA P-256 is available. The key is compiled into the bootloader. Upstream has no KMU key storage; the nRF Connect SDK has. |
| Upgrade modes | Swap using offset, swap using move, swap with scratch, overwrite only. Swap modes revert an image that does not confirm. |
| Downgrade prevention | `MCUBOOT_DOWNGRADE_PREVENTION`: software check of the image version, or of a security counter in the image with `..._SECURITY_COUNTER` (swap using move, offset or scratch). `MCUBOOT_HW_DOWNGRADE_PREVENTION` needs the functions `boot_nv_security_counter_*`. The Zephyr port of upstream MCUboot does not implement them. |
| Built and run in this work | Built for the nRF54L15 DK with sysbuild: Ed25519, swap using offset, downgrade prevention by version. Run as a `native_sim` program with the same swap mode (Section 8.2). Not run on hardware. |

### 7.2 Two checks

```
author ── signs ──> SUIT manifest ──> server ── fw-offer (OSCORE) ──> device
                                                                       │
   1. application: courier-suit verifies the manifest      <───────────┘
      (signature with an author key, vendor, class), courier-device checks
      the sequence numbers (Appendix A, rules 1 and 2)
   2. application: blob blocks, hash per block, decryption, write to slot 1
   3. application: SHA-256 of the plaintext image equals the signed digest
   4. application: requests a test upgrade, stores "trial boot", resets
   5. MCUboot: verifies its own signature over the image in slot 1,
      checks the version, swaps, boots
   6. new image: local test, then boot_write_img_confirmed(), then
      courier_fw_trial_result(true); otherwise reset and MCUboot reverts
```

- The SUIT manifest is the authority for fetch and install. Nothing is
  fetched before step 1 succeeds. A server without the author key cannot
  start a transfer.
- MCUboot is the authority for boot. It does not know SUIT. An image that
  reaches slot 1 by another path still needs the MCUboot signature.
- The image in the blob is a signed MCUboot image (header, payload, TLVs).
  `suit-parameter-image-digest` covers these bytes.
- The author key (SUIT) and the MCUboot key are different keys with
  different owners. A product may give both to one party. It then loses the
  separation.
- Downgrade: Appendix A rule 1 in the application, with the sequence number
  of the manifest. `MCUBOOT_DOWNGRADE_PREVENTION` in the bootloader, with
  the image version. The build must derive both from one release number,
  so that they never disagree. A hardware counter is not available
  upstream (Section 7.1).
- Power loss: the stack stores its update state before each step. A block
  is durable before the device asks for the next one. MCUboot swap modes
  survive a power loss during the swap.
- The order in step 6 matters. If the stack records the new sequence number
  first and the power fails, MCUboot restores the old image and the device
  reports a number that does not run.
- The old image can start in the state "trial boot": after a power loss
  before step 4 is complete, and after a revert. The port compares the
  running image with the digest of the manifest
  (`Application::fw_new_image_runs`). The device then installs the image
  once more, or reports the rollback.
- Before step 4 the device reads the image back and checks the digest again.
  An image that changed in slot 1 after the transfer is not installed.

How `ota.c` uses the slot:

- Swap using offset expects the new image in the second sector of slot 1.
  `CONFIG_COURIER_FW_IMAGE_IN_SECOND_SECTOR` selects this position.
- The port decrypts a block with A128CTR (RustCrypto, already in the image for
  OSCORE) and writes it. The memory never holds the ciphertext.
- The port accepts memories without explicit erase only, such as RRAM. On
  another memory it refuses the image.
- `Application::fw_image_max` reports the slot size without the area of
  MCUboot. The device rejects a larger image before the transfer (-8).

Restrictions:

1. No return after the confirmation. MCUboot reverts only an image that is
   not confirmed. Appendix A rule 4 (server check after the trial boot) needs
   a return after that time. The device therefore rejects an offer with a
   server check (key 4) with the error -9. `ARCHITECTURE.md`, gap 61.
2. The author keys, the vendor identifier and the class identifier are part
   of the image (`courier_fw_trust_set`). A new author key therefore comes
   with an update that an existing key signed (Appendix A, rule 8).
3. The power-loss tests of the stack do not cover a cut during a block write
   to slot 1, during the hand-over to MCUboot or during the swap.

### 7.3 The manifest profile

One structure. Every deviation is an error. Deterministic encoding
(RFC 8949, Section 4.2.1): shortest heads, definite lengths, map keys in
ascending order, no duplicate keys.

```cddl
courier-envelope = SUIT_Envelope / #6.107(SUIT_Envelope)

SUIT_Envelope = {
  2 => bstr .cbor SUIT_Authentication,      ; suit-authentication-wrapper
  3 => bstr .cbor SUIT_Manifest,            ; suit-manifest
}

SUIT_Authentication = [
  bstr .cbor SUIT_Digest,                   ; digest of the manifest
  bstr .cbor COSE_Sign1_Tagged,             ; exactly one signature
]
SUIT_Digest = [ -16, bstr .size 32 ]        ; cose-alg-sha-256

COSE_Sign1_Tagged = #6.18([
  protected:   bstr .cbor { 1 => -9 },      ; alg: ESP256 (RFC 9864)
  unprotected: { ? 4 => bstr .size (1..32) },   ; optional kid
  payload:     nil,                         ; detached
  signature:   bstr .size 64,               ; r || s
])

SUIT_Manifest = {
  1 => 1,                                   ; suit-manifest-version
  2 => uint,                                ; suit-manifest-sequence-number
  3 => bstr .cbor {                         ; suit-common
    2 => [ [ h'00' ] ],                     ; suit-components: one component
    4 => bstr .cbor [                       ; suit-shared-sequence
      20, {                                 ; suit-directive-override-parameters
        1 => bstr .size 16,                 ; suit-parameter-vendor-identifier
        2 => bstr .size 16,                 ; suit-parameter-class-identifier
        3 => bstr .cbor SUIT_Digest,        ; suit-parameter-image-digest, plaintext image
        14 => uint .le 4294967295,          ; suit-parameter-image-size, plaintext image
      },
      1, 15,                                ; suit-condition-vendor-identifier
      2, 15,                                ; suit-condition-class-identifier
    ],
  },
  7 => bstr .cbor [ 3, 15 ],                ; suit-validate: suit-condition-image-match
  ? 9 => bstr .cbor [ 23, 2 ],              ; suit-invoke: suit-directive-invoke
  20 => bstr .cbor [                        ; suit-install
    20, { 25 => bstr .cbor courier-fetch-args },   ; suit-parameter-fetch-arguments
    21, 2,                                  ; suit-directive-fetch
    3, 15,                                  ; suit-condition-image-match
  ],
}

courier-fetch-args = {                      ; spec.md, Appendix A
  1 => bstr .size 16,                       ; blob-id, over the transported bytes
  2 => uint .le 1048576,                    ; blob size
  ? (3 => -65534, 4 => bstr .size 16),      ; A128CTR and the initial counter block
}
```

Notes:

- The signed content is the `Sig_structure` of RFC 9052 with context
  `"Signature1"`, the protected header above, an empty external AAD and, as
  payload, the bytes of the encoded `SUIT_Digest` (draft 38, Section 8.3).
- The digest input is the manifest with the head of its byte string. Draft 38
  says "computed over the bstr-wrapped SUIT_Manifest". Examples 0 and 1 of the
  draft confirm it (test `draft_examples`).
- The tag 107 is optional. The examples of the draft have it, and the author
  tool writes it. The tag and the `kid` are not signed and have no effect.
- The reporting policy values (15 and 2) are fixed. The device creates no
  SUIT report. A manifest with another value is rejected.
- For an image without encryption the blob is the image, and blob size
  equals image size. With A128CTR the ciphertext has the length of the
  image. The processor rejects a manifest with two different sizes.
- The profile is the profile `suit-sha256-esp256-ecdh-a128ctr` of
  draft-ietf-suit-mti-23 without the ECDH key agreement. The content key
  reaches the device in `fw-offer` inside OSCORE (`spec.md`, Appendix A).
- Size. The largest envelope of this structure has 343 bytes: tag 107, a
  sequence number of 9 bytes, a `kid` of 32 bytes, `suit-invoke`, and
  encryption (test `largest_envelope`). `courier_suit::ENVELOPE_MAX` has this
  value. The offer with this envelope, a content key and key 3 is an OSCORE
  message of 424 bytes (test `largest_offer_fits_one_message`). The device
  accepts 512 bytes. A typical encrypted release has an envelope of 297 bytes.
- A server product that is built on this core defines the same structure
  in its own interface document. Section 12, risk 2 lists the points where
  that document and this one differ.

### 7.4 Interface of `courier-suit`

```rust
pub const ENVELOPE_MAX: usize = 343;
pub const KID_MAX: usize = 32;
pub const AUTHOR_KEYS: usize = 2;
pub struct AuthorKey(pub [u8; 65]);            // SEC1, 04 || X || Y, public
pub struct Trust<'a> { author_keys: &'a [AuthorKey], vendor_id: [u8; 16], class_id: [u8; 16] }
pub struct Manifest { sequence: u64, digest: [u8; 32], image_digest: [u8; 32],
                      image_size: u32, fetch: FetchArgs, author_key: u8 }
pub enum Error { Unsupported = -20, TooLarge = -21, Format = -22, Digest = -23,
                 Signature = -24, WrongProduct = -25, Fetch = -26 }
pub fn verify(envelope: &[u8], trust: &Trust<'_>) -> Result<Manifest, Error>;
pub fn unverified_sequence(envelope: &[u8]) -> Option<u64>;
pub struct ImageCheck;                         // new(size, &digest), update(part), finish() -> bool
```

The feature `author` (host only) builds and signs envelopes. The program
`courier-suit-tool` uses it: `keygen`, `public`, `release`, `verify`. It is a
tool for test releases, with the private key in a file.

`courier-zephyr` (`app.rs`, `fw_verify_manifest`) calls `verify` with the
trust anchors from `courier_port_fw_trust` and maps the result to
`courier_device::FwManifest`. `Error::code()` goes to `fw-status`, key 5.

Processing order in `verify`: size limit, envelope structure, digest of the
manifest bytes, signature with each author key, then the content. No field
of the manifest is used before the signature is verified. The comparison of
vendor and class identifier takes constant time. The function does not
compare sequence numbers; `courier-device` does.

### 7.5 Error codes of `fw-status`, key 5

`spec.md` defines none (`ARCHITECTURE.md`, gap 28). This implementation
sends:

| Code | Source | Meaning |
|------|--------|---------|
| -1 | device | Sequence number too low, or another manifest with the same number |
| -2 | device | Blob reference or content key unusable |
| -3 | device | Another transfer or a trial boot is in progress |
| -4 | device | Digest of the plaintext image is wrong |
| -5 | device | Local test failed |
| -6 | device | No verified response of the server in the time of key 4 |
| -7 | device | No manifest processor, or no trust anchors |
| -8 | device | Image larger than the slot |
| -9 | device | Offer with a server check, but the device cannot restore the old image after the confirmation |
| -20 | suit | Manifest uses a part of SUIT outside the profile |
| -21 | suit | Envelope too large |
| -22 | suit | Not an envelope in the encoding of the profile |
| -23 | suit | Digest in the wrapper is not the digest of the manifest |
| -24 | suit | No author key verifies the signature |
| -25 | suit | Other vendor or class |
| -26 | suit | Fetch arguments invalid |

Missing: storage fault, cancelled by the server, supply too low. A server that uses another numbering maps these
values. One numbering in `spec.md` is the better solution.

## 8. Radio without hardware

### 8.1 Design

```
zephyr.exe (native_sim) ── HCI H4 over TCP ── Bumble controller "device"  ┐
                                                                           ├ LocalLink (virtual air)
gateway side            ── in process ─────── Bumble controller "gateway" ┘
```

- Zephyr's `native_sim` has the HCI driver `zephyr,bt-hci-userchan`. The
  option `--bt-dev` takes `hciN`, a UNIX socket path or `ip:port`.
- Bumble (Apache-2.0, version 0.0.236 of 2026-10-15, Python 3.11 or later)
  has a virtual controller and a link object that connects controllers. It
  is a test tool. It is not part of the device and not a dependency of a
  crate. It is installed into a virtual environment
  (`zephyr/scripts/radio/requirements.txt`).
- `zephyr/scripts/radio/smoke.py` starts both controllers, starts
  `zephyr.exe` with `-bt-dev=127.0.0.1:<port> -uart_stdinout`, provisions
  the device through its shell and acts as the gateway radio with a Bumble
  host.

What the smoke test checks:

1. A device without an identity sends no advertisement.
2. `courier provision` prints a registration line with a CCS. A second
   call does not replace the identity.
3. After `courier bind` the device advertises Profile L: 31 bytes, AD type
   0x21, version 1, `DATA_READY` set, connectable, non-resolvable private
   address.
4. Connection, ATT_MTU 247, service and characteristic discovery, CCCD.
5. The first frame is `info` (entry 254) and names the server. The second
   frame has 67 bytes: a MSG frame header of 4 bytes and the 63 bytes of
   `message_1` in CoAP (`spec.md`, Appendix B).

Bumble's controller does not implement the command
`HCI_Host_Number_Of_Completed_Packets`. The sample disables
`CONFIG_BT_HCI_ACL_FLOW_CONTROL` on `native_sim`. The HCI driver of
`native_sim` drops packets without a free buffer. The system test therefore
sends one ACL packet per 1.5 ms.

### 8.2 System test

`zephyr/scripts/system-test.sh` runs the real programs:

```
sample + MCUboot (native_sim) -- HCI --> Bumble -- virtual air --> Bumble (central)
                                                                      | loopback TCP
        courier-server <-- HTTPS (TLS 1.3, private CA) --> courier-gateway --radio-bridge
```

The gateway program is the program of `courier-demo`. Only its radio is
replaced: `--radio-bridge` connects it to Bumble in place of BlueZ. Five
scenarios run at the same time:

| Scenario | Proof at the device and at the server |
|----------|----------------------------------------|
| `telemetry` | Provisioning, key exchange, value with response, requests to the device, restart with the same storage, gateway without network, later delivery while the device is off |
| `update` | A signed and encrypted image is fetched, verified, swapped by MCUboot and confirmed. An older sequence number and another image with the same number are refused (-1). An image whose local test fails is reverted. |
| `trial` | A new image hangs before `courier_start()`: the timer of the trial boot resets it after 330 s of simulated time. A new image cannot start Bluetooth: the sample resets. In both cases MCUboot restores the previous image, and the server gets the state RolledBack (-5). A confirmed image has no timer. |
| `refusal` | Foreign signature (-24), wrong content key (-4), changed blob frames on the radio link: the blocks are not accepted and are fetched again |
| `attack` | The image in slot 1 is changed. Before the activation the device does not install it. After the activation MCUboot refuses it. |

`native_sim` ends its process at a reset. The test starts MCUboot and then
the image that MCUboot selects. MCUboot is the same source as for the
nRF54L15, with the same signature type and swap mode. What this does not
show: the jump from MCUboot to the image, the RRAM driver, a power loss
during the swap, the debug lock, and time.

### 8.3 A real adapter

The same `zephyr.exe` takes `-bt-dev=hci1` on Linux. The process needs
`CAP_NET_ADMIN`, and the adapter must be down (`hciconfig hci1 down`), so
that BlueZ does not use it. Not run. The rules of this work forbid radio
use on the development machine.

### 8.4 The Raspberry Pi gateway

`deploy/raspberry-pi/README.md` has the build, the installation, the
hardening and the steps of the first hardware test. Machine: Raspberry Pi
3 B, Raspbian 11, 32-bit, glibc 2.31, BlueZ 5.55, a controller with
Bluetooth 4.1.

- `courier-gateway` is built without the server code. No crate with key
  handling is in its dependency tree.
- `deploy/raspberry-pi/vm-test.sh` boots an emulated ARMv7 machine with a
  Debian 11 kernel, systemd 247, BlueZ 5.55 and the systemd unit. Its
  Bluetooth controller is a virtual controller of Bumble. The scenario
  covers key exchange, requests and an update over the real BlueZ path.
- BlueZ 5.55 does not report the ATT_MTU. `courier-ble` reads it with
  `AcquireWrite`.
- No LE Data Length Extension on this controller: link-layer payloads stay
  at 27 bytes. The throughput is lower and not measured.
- `native_sim` in 32 bit: `debian11-toolchain.sh` provides the C library of
  Debian 11, and `build-native-sim-armv7.sh` builds a binary for it. The
  binary passes the smoke test under `qemu-arm`. It did not run on the
  Raspberry Pi.
- Two differences to the 64-bit build. The precompiled `compiler_builtins` of
  this Rust target reference `rust_eh_personality`; the module defines the
  symbol for this case (`port_fatal.c`). `usize` and pointers have 4 bytes.

## 9. Provisioning

### 9.1 Rules

- The device creates its static key pair with its own CSPRNG
  (`courier_identity_create`). No function of the C API returns the private
  key. The key goes to the storage port and nowhere else.
- An identity is never replaced. A second call returns `-EALREADY`.
- Only `CRED_I` leaves the device. It is public (`spec.md` 8.1).
- Claim code. Without the argument `claim` the device has no claim
  permission, and nothing but `CRED_I` leaves it. With `claim` the device
  creates a 16-byte code, stores its hash and prints the code once. The
  code is a secret of the owner (`spec.md` 8.7). This is the one exception
  to "only the public credential leaves the device", and it is off by
  default.

### 9.2 Developer path

```
uart:~$ courier provision SN-0001
courier-registration:1:a20267534e2d30303031...           <- CRED_I in hex
uart:~$ courier bind iot.example.com a2026f696f742e...    <- CRED_R in hex
binding 0 to iot.example.com
uart:~$ courier status
identity yes, bindings 0x01, active 0x00, state 2, budget 12
```

`zephyr/scripts/registration.py <prefix> [capture]` reads the registration
line from a console capture and writes:

| File | Content |
|------|---------|
| `<prefix>.cred` | `CRED_I` as bytes. The format of `device.cred` of `courier-demo`. |
| `<prefix>.json` | `cred_i` in hex and base64url, `cred_i_sha256`, `subject`, `kid`, the public key |

The script checks that the line is a CCS with a P-256 key. It uses only
the Python standard library.

### 9.3 Not covered

- The shell is open. A production image must not contain
  `courier bind` and `courier provision` without a factory lock. Z-8.
- `courier_bind` creates a home record with version 1 and one `CRED_R`.
  A second credential and a version are not offered.
- Deleting an identity or a binding (factory reset) has no function.
- `courier provision <subject> claim` stores the identity before it prints
  the claim code, and the device keeps only the hash. After a power cut
  between both steps nobody knows the code, and no command creates a new one.
  The fix belongs to Z-8.
- Paths of requests: the module rejects a Uri-Path segment that is empty or
  contains NUL or `/`. The application gets no callback for such a request.
- Fields of a product above Courier (enrolment identifiers, a hello
  message) are application data. They are not part of this module.

## 10. What ran

`scripts/ci-zephyr.sh <west workspace>` runs checks 3 to 11. Environment: Docker
container `courier-zbuild` (Linux arm64, Ubuntu 24.04, gcc 13.3), rustc
1.100.1, Zephyr 4.4.99 (`df244464c2b6`) and MCUboot mounted read-only, Zephyr
SDK 1.0.1. Host: macOS.

| # | Check | Result |
|---|-------|--------|
| 1 | `cargo test --workspace --locked` | Pass |
| 2 | `cargo clippy` with `-D warnings` for the changed crates | No finding |
| 3 | `tests/storage` (RRAM, NOR, and with the settings subsystem on its own partition), `tests/ble_port`, `tests/interface`, `tests/power_cut`. A build with Courier and the settings subsystem on one partition must fail. | Pass |
| 4 | `radio/smoke.py`, `radio/e2e.py` on `native_sim/native/64` | Pass |
| 5 | `radio/smoke.py` with the 32-bit binary for Debian 11 under `qemu-arm`. The binary needs glibc 2.28 or later. | Pass |
| 6 | `system-test.sh`, five scenarios (Section 8.2) | Pass |
| 7 | `tests/stack` on a Cortex-M33 in QEMU, up to a complete firmware transfer | Pass. Peak 25484 bytes. |
| 8 | nRF54L15 DK with MCUboot, variants `dev`, `update`, `production-test-key`. The script checks the debug port lock in both images of the field variant, and that `production.conf` alone does not build. | Builds. Sizes: `zephyr/README.md`. |
| 9 | Gateway for armhf and arm64 | Builds. Needs glibc 2.30 or later. |
| 10 | armhf gateway under `qemu-arm` in a container with Debian 11 | Starts, ends with an error because the container has no D-Bus |
| 11 | armhf gateway in an emulated ARMv7 machine (Section 8.4) | Pass: key exchange, request, update, stop and start of `bluetoothd` |

Did not run:

- Anything on an nRF54L15, on a Raspberry Pi or with a radio. The flash
  commands. The arm64 gateway.
- The jump from MCUboot to the image, a power cut during the swap, the debug
  lock of the field variant, the watchdog of the trial boot.
- An update with an image of the size of the nRF54L15 image. The test images
  have about 62 KB.
- `native_sim` on x86_64.

## 11. Work packages

### S: SUIT processor (`crates/courier-suit`)

Done on 2026-12-23. The table states the acceptance criteria.

| # | Task | Done when |
|---|------|-----------|
| S-1 | Compute the largest envelope of Section 7.3 and the size of the resulting offer. Set `ENVELOPE_MAX` from it. | A test builds the largest envelope and asserts both numbers. |
| S-2 | Fix the digest input and the `Sig_structure` with the example of draft 38, Appendix B. | A test verifies the draft example, or documents why it is outside the profile and uses its digest and signature bytes. |
| S-3 | Implement `verify` and `unverified_sequence` for Section 7.3 with `minicbor`, `sha2`, `p256` (`ecdsa`), `subtle`. No heap. | Valid envelopes: plain, encrypted, with and without `invoke`, with and without `kid`. |
| S-4 | Negative tests: one per rule that can fail, each with its error code. At least: other key, other order, indefinite length, non-shortest head, duplicate key, second component, second signature, other algorithm, changed manifest byte, changed signature byte, other vendor, other class, bad fetch arguments, trailing bytes, too large. | Every case returns the expected `Error`. |
| S-5 | No panic on any input: a test with random bytes and with every single-byte change of a valid envelope. | Runs in the workspace tests in less than 10 s. |
| S-6 | Feature `author` (`std`): build and sign an envelope, for tests and tools. Test keys are generated in the test or marked as public test vectors. | The round trip passes. Vectors in `tests/vectors/` with a README that marks them as test material. |
| S-7 | The crate builds for `thumbv8m.main-none-eabihf` without `std`. | `build-rust-lib.sh thumbv8m.main-none-eabihf <dir> fw-update` passes. |

### Z: Zephyr module (`crates/courier-zephyr`, `zephyr/`)

| # | Task | State |
|---|------|-------|
| Z-1 | Gateway and server on the other side of the virtual radio | Done. Section 8.2. |
| Z-2 | Power-loss test of the storage port | Done: `tests/storage`, `tests/power_cut`. |
| Z-3 | Two advertised entries (recovery): alternation and address | Tested in `tests/ble_port`. Advertising sets are not implemented. |
| Z-4 | `ota.c`, MCUboot with sysbuild | Done. Section 7.2 lists the restrictions. |
| Z-5 | Stack of the Courier thread | Measured in QEMU. Not measured on the DK. |
| Z-6 | Build with the Zephyr SDK, build for Debian 11 | Done. `native_sim` on x86_64 did not run. |
| Z-7 | Field variant: `SB_CONFIG_SAMPLE_PRODUCTION`, `production.conf`, `sysbuild/mcuboot_production.conf` | Builds. Not run on hardware. |
| Z-8 | Factory lock for provisioning commands, factory reset | Open |
| Z-9 | Build-time check of the shared structures | Done: `src/abi_check.c`. |
| Z-10 | Blob interface for the application. Back-off for a reset loop. | Open |

## 12. Risks

1. No cryptographic review (R-01). The Zephyr port adds an FFI boundary
   and platform code under the same condition.
2. Differences to the interface document of a server product that is built
   on this core (read on 2026-12-23, not part of this repository):
   - Envelope limit: 640 bytes there, 343 here. The fixed structure has at
     most 343 bytes, so the difference has no effect.
   - Error codes of `fw-status`: positive values 1 to 12 there, the values
     of Section 7.5 here. Device and server must agree.
   - Key storage: "MUST use the key management unit" there. This revision
     stores the key in NVS (Section 6.5).
   - An image of more than 712 KB does not fit the secondary slot of the
     DK, whatever the blob limit is.
3. Keys in plaintext in flash until K2 and K3.
4. `lakers` 0.8.0 is not hardened against malformed input
   (`ARCHITECTURE.md` 4.2). The measures hold only with the workspace
   profile. The Zephyr build uses it. A product that builds the crates in
   another workspace loses measure 7.
5. RUSTSEC-2026-0387 in `crypto-bigint` is open and affects the static key
   operation.
6. The stack size is measured in QEMU without the FPU. The callbacks of an
   application use the same stack.
7. A slot has 712 KB. TF-M or a larger application reduce the margin.
8. The storage partition of 36 KB may be too small for the queue and the
   contexts under wear (Section 5.2).
9. The SUIT documents are not RFCs. Code points can still change.
10. A confirmed image cannot be reverted (Section 7.2, restriction 1).
11. The Bluetooth 4.1 controller of the Pi has no Data Length Extension.
    Throughput for blobs is not measured.
12. `bt_gatt_notify` and flash writes block the one thread. A long
    garbage collection of NVS during a session can pass the 5 s inactivity
    limit of `spec.md` 4.4.

## 13. Gaps of `spec.md`

`ARCHITECTURE.md`, Section 9, gaps 61 to 67 record what this work found:

| Gap | Topic |
|-----|-------|
| 61 | Trial boot and server check with a bootloader that reverts at a reset |
| 62 | Error codes of `fw-status` |
| 63 | The manifest structure, the digest input and the reporting policy are not fixed |
| 64 | Address changes more often than the EID |
| 65 | Largest envelope for a device with the minimum message limit |
| 66 | Power loss around the trial boot, order of the confirmation |
| 67 | Start and end of the validity of an author key |
