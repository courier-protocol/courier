#!/bin/sh
# Builds MCUboot itself as a native_sim program, inside the container of container.sh. It has the
# options of the nRF54L15 build: swap using offset, Ed25519, downgrade prevention, memory without
# erase. It works on the flash file of the device sample.
#
# The program ends with a crash after "Jumping to the first image slot": it cannot start an
# image. The test (radio/system.py) reads the messages before that and the flash file.
#
# Output: $BUILD/zephyr/zephyr.exe, key: $BUILD/../boot-key.pem (for tests, created here)
set -eu
export ZEPHYR_BASE=${ZEPHYR_BASE:-/zephyrproject/zephyr}
export ZEPHYR_TOOLCHAIN_VARIANT=host
MCUBOOT=${MCUBOOT:-/zephyrproject/bootloader/mcuboot}
SAMPLE=/courier/zephyr/samples/device
BUILD=${BUILD:-/cache/build/mcuboot_native}
KEY=$(dirname "$BUILD")/boot-key.pem
[ -f "$KEY" ] || (umask 077 && python3 "$MCUBOOT/scripts/imgtool.py" keygen -t ed25519 -k "$KEY")
cmake -GNinja -B "$BUILD" -S "$MCUBOOT/boot/zephyr" -DBOARD=native_sim/native/64 \
    -DEXTRA_CONF_FILE="$SAMPLE/sysbuild/mcuboot.conf" \
    -DEXTRA_DTC_OVERLAY_FILE="$SAMPLE/boards/native_sim_native_64.overlay" \
    -DCONFIG_FLASH_SIMULATOR_EXPLICIT_ERASE=n \
    -DCONFIG_BOOT_SWAP_USING_OFFSET=y \
    -DCONFIG_BOOT_SIGNATURE_TYPE_ED25519=y \
    -DCONFIG_BOOT_SIGNATURE_KEY_FILE=\""$KEY"\"
ninja -C "$BUILD"
