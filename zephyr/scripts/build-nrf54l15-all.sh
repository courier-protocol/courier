#!/bin/bash
# Builds the three variants of the nRF54L15 image with MCUboot inside the container of
# container.sh, prints the sizes and copies the images to target/nrf54l15:
#   dev         shell and log, no firmware update
#   update      dev with firmware update
#   production-test-key
#               firmware update, no shell, no log, debug port locked in MCUboot and in the
#               device image. Not for the first test: the lock stays until the chip is erased.
# All variants have the same MCUboot key, a test key in the cache volume, and the author key of
# system-test.sh. The directory name of the field variant says so: such an image is no product.
# For a product: build-nrf54l15.sh with BOOT_KEY and with its own author key.
#
# The script also checks that a build with production.conf alone fails, because MCUboot would
# open the debug port.
set -eu
export PATH=/cache/cargo/bin:$PATH
OUT=/cache/build
S=/courier/zephyr/scripts
IMGTOOL=${IMGTOOL:-/zephyrproject/bootloader/mcuboot/scripts/imgtool.py}
export BOOT_KEY=$OUT/boot-key.pem
umask 077
[ -f "$BOOT_KEY" ] || python3 "$IMGTOOL" keygen -t ed25519 -k "$BOOT_KEY"
(cd /courier && nice cargo build -q --locked -p courier-suit --features author \
    --target-dir $OUT/peer)
TOOL=$OUT/peer/debug/courier-suit-tool
[ -f $OUT/author.pem ] || $TOOL keygen --key $OUT/author.pem >/dev/null
umask 022
UPDATE=("-Ddevice_CONFIG_SAMPLE_AUTHOR_KEY=\"$($TOOL public --key $OUT/author.pem)\""
    -Ddevice_CONFIG_SAMPLE_FW_SEQUENCE=1)

variant() { # name [cmake args]
    local name=$1 dir=$OUT/nrf54l15_$1 to=/courier/target/nrf54l15/$1
    shift
    # A change of the sysbuild options needs a new configuration.
    if [ -f "$dir/CMakeCache.txt" ] && [ "$(cat "$dir.args" 2>/dev/null)" != "$*" ]; then
        rm -rf "$dir"
    fi
    mkdir -p "$dir" && echo "$*" >"$dir.args"
    if ! BUILD=$dir nice $S/build-nrf54l15.sh "$@" >"$dir.build.log" 2>&1; then
        echo "FAIL nrf54l15 $name ($dir.build.log)"
        return 1
    fi
    mkdir -p "$to"
    cp "$dir/mcuboot/zephyr/zephyr.hex" "$to/mcuboot.hex"
    cp "$dir/device/zephyr/zephyr.signed.hex" "$to/device.hex"
    cp "$dir/device/zephyr/zephyr.signed.bin" "$to/device.bin"
    echo "PASS nrf54l15 $name"
    grep "^debug port lock" "$dir.build.log" | sed 's/^/  /' || true
    # Sizes of the linker. An incremental build does not print them.
    awk '$1 == "FLASH:" { image = $4 == 62 ? "mcuboot" : "device"; flash = $2 }
        $1 == "RAM:" { printf "  %-8s flash %6d bytes, RAM %6d bytes\n", image, flash, $2 }' \
        "$dir.build.log"
}
failed=0
variant dev || failed=1
variant update -Ddevice_EXTRA_CONF_FILE=update.conf "${UPDATE[@]}" || failed=1
rm -rf /courier/target/nrf54l15/production $OUT/nrf54l15_production*
variant production-test-key -DSB_CONFIG_SAMPLE_PRODUCTION=y \
    -Ddevice_EXTRA_CONF_FILE=update.conf "${UPDATE[@]}" || failed=1

# Review finding: production.conf alone locked the debug port in the device image only.
dir=$OUT/nrf54l15_lock_app_only
rm -rf $dir
export ZEPHYR_BASE=${ZEPHYR_BASE:-/zephyrproject/zephyr}
export ZEPHYR_TOOLCHAIN_VARIANT=zephyr
export ZEPHYR_SDK_INSTALL_DIR=${ZEPHYR_SDK_INSTALL_DIR:-/cache/sdk/zephyr-sdk-1.0.1}
if cmake -GNinja -B $dir -S /zephyrproject/zephyr/share/sysbuild \
    -DAPP_DIR=/courier/zephyr/samples/device -DBOARD=nrf54l15dk/nrf54l15/cpuapp \
    "-DSB_CONFIG_BOOT_SIGNATURE_KEY_FILE=\"$BOOT_KEY\"" \
    -Ddevice_EXTRA_CONF_FILE=production.conf >$dir.build.log 2>&1 &&
    ! ninja -C $dir/device CMakeFiles/app.dir/src/main.c.obj >>$dir.build.log 2>&1 &&
    grep -q "debug port lock needs MCUboot with the lock" $dir.build.log; then
    echo "PASS nrf54l15 a debug port lock in the device image alone is refused"
else
    echo "FAIL nrf54l15 production.conf alone must not build ($dir.build.log)"
    failed=1
fi
exit $failed
