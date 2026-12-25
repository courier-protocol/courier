#!/bin/sh
# Builds the demo gateway for a Raspberry Pi in a Debian 11 container and runs the armhf program
# once under emulation. Needs Docker. The Rust toolchain is in the volume of
# zephyr/scripts/container.sh.
#
#   deploy/raspberry-pi/build.sh [output directory]      default: target/raspberry-pi
#
# Results, linked against glibc 2.31 (Raspberry Pi OS 11 and later):
#   armhf/courier-gateway    32-bit system: armv7, hard float
#   arm64/courier-gateway    64-bit system
#
# Debian 11 has no support any more; its packages are at archive.debian.org. They are build
# tools only. The program uses libdbus and glibc of the system on which it runs.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$ROOT/target/raspberry-pi}
RUST=${COURIER_RUST_VERSION:-1.100.1}
IMAGE=courier-pi-build
NAME=courier-pi-build-$$
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

docker build -q -t $IMAGE - >/dev/null <<'EOF'
FROM debian:bullseye-slim
RUN printf "deb http://archive.debian.org/debian%s bullseye%s main\n" "" "" -security -security \
    >/etc/apt/sources.list && dpkg --add-architecture armhf && dpkg --add-architecture arm64 && apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    ca-certificates curl cmake cpio kmod make file pkg-config qemu-user \
    crossbuild-essential-armhf crossbuild-essential-arm64 \
    libdbus-1-dev:armhf libdbus-1-dev:arm64 >/dev/null
EOF

docker volume create courier-zephyr-cache >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT INT TERM
docker run --rm --name "$NAME" --memory 2500m \
    -v "$ROOT":/courier:ro -v courier-zephyr-cache:/cache -v "$OUT":/out \
    -e RUSTUP_HOME=/cache/rustup -e CARGO_HOME=/cache/cargo -e RUST="$RUST" \
    $IMAGE sh -euc '
    if [ ! -x /cache/cargo/bin/cargo ]; then
        curl -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal \
            --default-toolchain "$RUST" >/dev/null
    fi
    export PATH=/cache/cargo/bin:$PATH
    rustup -q target add --toolchain "$RUST" \
        armv7-unknown-linux-gnueabihf aarch64-unknown-linux-gnu 2>/dev/null
    export PKG_CONFIG_ALLOW_CROSS=1
    export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
    export CC_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-gcc
    export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
    export PKG_CONFIG_PATH_armv7_unknown_linux_gnueabihf=/usr/lib/arm-linux-gnueabihf/pkgconfig
    export PKG_CONFIG_PATH_aarch64_unknown_linux_gnu=/usr/lib/aarch64-linux-gnu/pkgconfig
    for pair in armhf:armv7-unknown-linux-gnueabihf arm64:aarch64-unknown-linux-gnu; do
        dir=${pair%%:*} target=${pair#*:}
        cd /courier
        # Without the feature "server" no crate for keys is in the program.
        nice cargo build --locked --release -p courier-demo --no-default-features \
            --bin courier-gateway --target "$target" --target-dir /cache/build/raspberry-pi \
            --config "profile.release.strip=true"
        mkdir -p /out/$dir
        cp /cache/build/raspberry-pi/$target/release/courier-gateway /out/$dir/
        file /out/$dir/courier-gateway
        ${target%%-*}-linux-gnu*-objdump -T /out/$dir/courier-gateway 2>/dev/null || true
    done >/tmp/log
    grep ELF /tmp/log
    for f in /out/armhf/courier-gateway /out/arm64/courier-gateway; do
        newest=$(arm-linux-gnueabihf-readelf -V $f | grep -o "GLIBC_[0-9.]*" | sort -Vu | tail -1)
        echo "$f needs $newest"
        dpkg --compare-versions "${newest#GLIBC_}" le 2.31
    done
    # The program starts, reads its options and reports that there is no D-Bus.
    if qemu-arm -L /usr/arm-linux-gnueabihf -E LD_LIBRARY_PATH=/lib/arm-linux-gnueabihf:/usr/lib/arm-linux-gnueabihf \
        /out/armhf/courier-gateway >/tmp/run 2>&1; then
        echo "unexpected success without Bluetooth"; exit 1
    fi
    cat /tmp/run
    grep -qi "dbus\|d-bus" /tmp/run
'
ls -l "$OUT"/armhf "$OUT"/arm64
