#!/bin/sh
# Builds the device sample and MCUboot for the nRF54L15 DK (application core) with sysbuild.
#
#   docker exec courier-zbuild /courier/zephyr/scripts/build-nrf54l15.sh [extra cmake args]
#
# Without BOOT_KEY the script creates an Ed25519 key in the build directory. Such a key is for
# tests: it has no backup and no protection. For a product set BOOT_KEY to the key file.
#
# The SDK of the container is /cache/sdk/zephyr-sdk-<version>. Set ZEPHYR_SDK_INSTALL_DIR for
# another one.
#
# Field variant: add -DSB_CONFIG_SAMPLE_PRODUCTION=y. It locks the debug port in MCUboot and in
# the device image and needs BOOT_KEY. The script checks the configuration of both images.
#
# Output below $BUILD: mcuboot/zephyr/zephyr.hex, device/zephyr/zephyr.signed.hex
set -eu
export PATH=/cache/cargo/bin:$PATH
export ZEPHYR_BASE=${ZEPHYR_BASE:-/zephyrproject/zephyr}
export ZEPHYR_TOOLCHAIN_VARIANT=${ZEPHYR_TOOLCHAIN_VARIANT:-zephyr}
export ZEPHYR_SDK_INSTALL_DIR=${ZEPHYR_SDK_INSTALL_DIR:-/cache/sdk/zephyr-sdk-1.0.1}
BOARD=${BOARD:-nrf54l15dk/nrf54l15/cpuapp}
BUILD=${BUILD:-/cache/build/nrf54l15}
IMGTOOL=${IMGTOOL:-/zephyrproject/bootloader/mcuboot/scripts/imgtool.py}
mkdir -p "$BUILD"
production=0
for a in "$@"; do
    case $a in -DSB_CONFIG_SAMPLE_PRODUCTION=y) production=1 ;; esac
done
if [ $production = 1 ] && [ -z "${BOOT_KEY:-}" ]; then
    echo "The field variant needs BOOT_KEY: a key that this script creates is a test key." >&2
    exit 2
fi
if [ -z "${BOOT_KEY:-}" ]; then
    BOOT_KEY=$BUILD/test-signing-key.pem
    [ -f "$BOOT_KEY" ] || (umask 077 && python3 "$IMGTOOL" keygen -t ed25519 -k "$BOOT_KEY")
fi
cmake -GNinja -B "$BUILD" -S "$ZEPHYR_BASE/share/sysbuild" \
    -DAPP_DIR=/courier/zephyr/samples/device -DBOARD="$BOARD" \
    "-DSB_CONFIG_BOOT_SIGNATURE_KEY_FILE=\"$BOOT_KEY\"" "$@"
ninja -C "$BUILD"

# The debug port lock counts only if both images have it: MCUboot runs first after a reset.
if [ $production = 1 ]; then
    for image in mcuboot device; do
        for option in CONFIG_NRF_APPROTECT_LOCK CONFIG_NRF_SECURE_APPROTECT_LOCK; do
            if ! grep -q "^$option=y" "$BUILD/$image/zephyr/.config"; then
                echo "FAIL $image has no $option: the debug port is open" >&2
                exit 1
            fi
        done
        for option in CONFIG_SERIAL CONFIG_LOG CONFIG_CONSOLE; do
            if grep -q "^$option=y" "$BUILD/$image/zephyr/.config"; then
                echo "FAIL $image has $option" >&2
                exit 1
            fi
        done
    done
    echo "debug port lock: set in mcuboot and device, no console, no log"
fi
