#!/bin/sh
# Builds the device-side crates and links the example firmware for thumbv7em-none-eabihf.
# liboscore contains C code. cc-rs and bindgen need a C cross compiler with libc headers.
# The script uses arm-none-eabi-gcc from PATH, or the Zephyr SDK in ZEPHYR_SDK_INSTALL_DIR.
set -eu
T=thumbv7em_none_eabihf
if command -v arm-none-eabi-gcc >/dev/null 2>&1; then
    CC=arm-none-eabi-gcc
    AR=arm-none-eabi-ar
    INC=$(dirname "$(arm-none-eabi-gcc -print-file-name=include/stdint.h 2>/dev/null)")/../../../../arm-none-eabi/include
elif [ -n "${ZEPHYR_SDK_INSTALL_DIR:-}" ] && [ -x "$ZEPHYR_SDK_INSTALL_DIR/arm-zephyr-eabi/bin/arm-zephyr-eabi-gcc" ]; then
    CC="$ZEPHYR_SDK_INSTALL_DIR/arm-zephyr-eabi/bin/arm-zephyr-eabi-gcc"
    AR="$ZEPHYR_SDK_INSTALL_DIR/arm-zephyr-eabi/bin/arm-zephyr-eabi-ar"
    INC="$ZEPHYR_SDK_INSTALL_DIR/arm-zephyr-eabi/arm-zephyr-eabi/include"
else
    echo "No ARM C compiler found. Install arm-none-eabi-gcc or set ZEPHYR_SDK_INSTALL_DIR." >&2
    exit 2
fi
cd "$(dirname "$0")/.."
env "CC_$T=$CC" "AR_$T=$AR" \
    "CFLAGS_$T=-mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16" \
    "BINDGEN_EXTRA_CLANG_ARGS_$T=-I$INC" \
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target/thumb}" \
    cargo build -j "${JOBS:-4}" --target thumbv7em-none-eabihf \
    -p courier-core -p courier-security -p courier-device \
    -p courier-firmware-example "$@"
