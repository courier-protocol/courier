#!/bin/sh
# Starts the build container (Linux, arm64 or x86_64) and installs the Rust toolchain and the
# Zephyr SDK for ARM into the cache volume. The Zephyr workspace is mounted read-only.
#
#   zephyr/scripts/container.sh <path to the west workspace>      start
#   zephyr/scripts/container.sh --remove                          remove the container
#
# Names: container courier-zbuild, volume courier-zephyr-cache (toolchain and build cache).
set -eu
NAME=courier-zbuild
IMAGE=${COURIER_ZEPHYR_IMAGE:-zephyrprojectrtos/ci-base:latest}
RUST=${COURIER_RUST_VERSION:-1.100.1}
SDK=${COURIER_ZEPHYR_SDK:-1.0.1}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
if [ "${1:-}" = "--remove" ]; then
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    exit 0
fi
WS=${1:?path to the west workspace (the directory that contains zephyr/)}
docker volume create courier-zephyr-cache >/dev/null
# NET_ADMIN: the system test takes the network address of the container away for a moment.
docker run -d --name "$NAME" --memory 3g --cap-add NET_ADMIN \
    -v "$ROOT":/courier -v "$WS":/zephyrproject:ro -v courier-zephyr-cache:/cache \
    -e RUSTUP_HOME=/cache/rustup -e CARGO_HOME=/cache/cargo \
    -e ZEPHYR_BASE=/zephyrproject/zephyr \
    "$IMAGE" sleep 86400 >/dev/null
docker exec "$NAME" sh -c '
    set -e
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        curl ca-certificates xz-utils gcc-arm-linux-gnueabihf libc6-dev-armhf-cross \
        qemu-user qemu-system-arm iproute2 >/dev/null
    if [ ! -x /cache/cargo/bin/cargo ]; then
        curl -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal \
            --default-toolchain '"$RUST"' \
            -t thumbv8m.main-none-eabihf -t armv7-unknown-linux-gnueabihf >/dev/null
    fi
    if [ ! -x /cache/venv/bin/python ]; then
        python3 -m venv /cache/venv
        /cache/venv/bin/pip -q install -r /courier/zephyr/scripts/radio/requirements.txt
    fi
    # tests/stack: Cortex-M33 without FPU.
    /cache/cargo/bin/rustup -q target add thumbv8m.main-none-eabi 2>/dev/null
    if [ ! -d /cache/sdk/zephyr-sdk-'"$SDK"'/gnu/arm-zephyr-eabi ]; then
        mkdir -p /cache/sdk && cd /cache/sdk
        A=$(uname -m)
        U=https://github.com/zephyrproject-rtos/sdk-ng/releases/download/v'"$SDK"'
        curl -sSfL "$U/sha256.sum" -o sums
        for F in zephyr-sdk-'"$SDK"'_linux-${A}_minimal.tar.xz \
                 toolchain_gnu_linux-${A}_arm-zephyr-eabi.tar.xz; do
            curl -sSfLO "$U/$F"
            grep " $F\$" sums | sha256sum -c -
        done
        tar xf zephyr-sdk-'"$SDK"'_linux-${A}_minimal.tar.xz
        mkdir -p zephyr-sdk-'"$SDK"'/gnu
        tar xf toolchain_gnu_linux-${A}_arm-zephyr-eabi.tar.xz -C zephyr-sdk-'"$SDK"'/gnu
        rm -f ./*.tar.xz
    fi
    /cache/cargo/bin/rustc -V'
