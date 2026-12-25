#!/bin/sh
# Builds the device sample for native_sim inside the container of container.sh.
#   docker exec courier-zbuild /courier/zephyr/scripts/build-native-sim.sh [extra cmake args]
# Output: /cache/build/native_sim/zephyr/zephyr.exe
set -eu
export PATH=/cache/cargo/bin:$PATH
export ZEPHYR_BASE=${ZEPHYR_BASE:-/zephyrproject/zephyr}
# native_sim uses the compiler of the host, not the Zephyr SDK.
export ZEPHYR_TOOLCHAIN_VARIANT=${ZEPHYR_TOOLCHAIN_VARIANT:-host}
BOARD=${BOARD:-native_sim/native/64}
BUILD=${BUILD:-/cache/build/native_sim}
cmake -GNinja -B "$BUILD" -S /courier/zephyr/samples/device -DBOARD="$BOARD" "$@"
ninja -C "$BUILD"
