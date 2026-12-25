#!/bin/sh
# Builds the image of the gateway for amd64 and arm64. Needs Docker, no buildx and no emulation.
#
#   deploy/container/build.sh [tag]          default: courier-gateway:dev
#
# Results: the images <tag>-amd64 and <tag>-arm64, and the programs in target/container/<arch>/.
# ARCHS="arm64" builds one of them. JOBS sets the number of compiler processes (default 2).
#
# The program is static (musl). The C code (aws-lc, libdbus) is compiled with the C compiler of
# Zig, which has the headers of both processors. libdbus comes from the crate `libdbus-sys`.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DIR=$ROOT/deploy/container
TAG=${1:-courier-gateway:dev}
ARCHS=${ARCHS:-amd64 arm64}
OUT=$ROOT/target/container
# rust:1.100.1-alpine3.25, index digest
BUILDER=rust@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32
NAME=courier-container-build-$$
mkdir -p "$OUT"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT INT TERM
docker volume create courier-container-cache >/dev/null
docker run --rm --name "$NAME" --memory "${MEMORY:-2g}" \
    -v "$ROOT":/courier:ro -v "$OUT":/out -v courier-container-cache:/cache \
    -e ARCHS="$ARCHS" -e JOBS="${JOBS:-2}" "$BUILDER" sh -euc '
    apk add -q --no-progress build-base cmake make perl zig
    # Only what the build needs. The source stays unchanged.
    mkdir /src && cd /courier && tar -c Cargo.toml Cargo.lock LICENSE crates | tar -x -C /src
    cd /src
    export CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target CARGO_INCREMENTAL=0
    export ZIG_GLOBAL_CACHE_DIR=/cache/zig ZIG_LOCAL_CACHE_DIR=/cache/zig
    export RUSTFLAGS="--remap-path-prefix=/src=/courier --remap-path-prefix=/cache/cargo=/cargo -C target-feature=+crt-static -C relocation-model=pic -C linker=rust-lld -C link-self-contained=yes -C link-arg=-zrelro -C link-arg=-znow"
    for a in $ARCHS; do
        case $a in amd64) m=x86_64 ;; arm64) m=aarch64 ;; *) echo "unknown processor $a" >&2; exit 2 ;; esac
        t=$m-unknown-linux-musl k=${m}_unknown_linux_musl
        rustup -q target add $t 2>/dev/null
        # cc-rs names the target in its own way. Zig gets it from here.
        printf "#!/bin/sh\nfor a in \"\$@\"; do shift; case \"\$a\" in --target=*) ;; *) set -- \"\$@\" \"\$a\" ;; esac; done\nexec zig cc -target %s-linux-musl \"\$@\"\n" $m >/usr/local/bin/cc-$m
        printf "#!/bin/sh\nexec zig ar \"\$@\"\n" >/usr/local/bin/ar-$m
        chmod +x /usr/local/bin/cc-$m /usr/local/bin/ar-$m
        export CC_$k=/usr/local/bin/cc-$m AR_$k=/usr/local/bin/ar-$m
        export CFLAGS_$k="-g0 -fstack-protector-strong -fno-sanitize=undefined"
        # Without the feature "server" no crate that handles keys of devices is in the program.
        cargo build --locked --release -j "$JOBS" --target $t --config "profile.release.strip=true" \
            -p courier-demo -p courier-ble --no-default-features --features dbus/vendored \
            --bin courier-gateway
        mkdir -p /out/$a
        cp /cache/target/$t/release/courier-gateway LICENSE /out/$a/
        if readelf -d /out/$a/courier-gateway | grep NEEDED; then echo "the program is not static" >&2; exit 1; fi
    done'
for a in $ARCHS; do
    docker build -q --platform "linux/$a" -t "$TAG-$a" -f "$DIR/Dockerfile" "$OUT/$a"
    docker image inspect -f "$TAG-$a {{.Architecture}} {{.Size}} bytes" "$TAG-$a"
done
