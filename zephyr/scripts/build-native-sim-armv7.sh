#!/bin/sh
# Cross-builds the device sample as native_sim for 32-bit ARM Linux (armv7, hard float)
# inside the container of container.sh.
#   docker exec courier-zbuild /courier/zephyr/scripts/build-native-sim-armv7.sh
# Output: /cache/build/native_sim_armv7/zephyr/zephyr.exe
# Run it in the container under emulation:
#   qemu-arm -L /usr/arm-linux-gnueabihf /cache/build/native_sim_armv7/zephyr/zephyr.exe ...
#
# The binary needs the C library of the cross compiler or a newer one. The compiler of
# Ubuntu 24.04 gives a binary for glibc 2.34 or later. A target with glibc 2.31
# (Debian 11, Raspbian 11) needs a cross compiler with that sysroot: set CROSS_COMPILE.
set -eu
export PATH=/cache/cargo/bin:$PATH
export ZEPHYR_BASE=${ZEPHYR_BASE:-/zephyrproject/zephyr}
export ZEPHYR_TOOLCHAIN_VARIANT=cross-compile
export CROSS_COMPILE=${CROSS_COMPILE:-/usr/bin/arm-linux-gnueabihf-}
BUILD=${BUILD:-/cache/build/native_sim_armv7}
cmake -GNinja -B "$BUILD" -S /courier/zephyr/samples/device -DBOARD=native_sim \
    -DNATIVE_TARGET_HOST=arm "$@"
ninja -C "$BUILD"
