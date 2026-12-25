#!/bin/sh
# All checks of the Zephyr device stack and of the gateway for the Raspberry Pi, without
# hardware. One command for a developer machine and for continuous integration.
#
#   scripts/ci-zephyr.sh <west workspace>
#
# Needs Docker with about 4 GB of memory and a west workspace with Zephyr and MCUboot (read
# only). The first run downloads the toolchains into the volume courier-zephyr-cache.
# Exit code 0 if every check passed. Artefacts:
#
#   target/raspberry-pi/{armhf,arm64}/courier-gateway
#   target/nrf54l15/{dev,update,production-test-key}/{mcuboot,device}.hex
#                                                     signed with a test key
#
# KEEP=1 leaves the container courier-zbuild running.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WS=${1:?path to the west workspace (the directory that contains zephyr/)}
failed=0

cleanup() {
    [ -n "${KEEP:-}" ] || "$ROOT/zephyr/scripts/container.sh" --remove
}
"$ROOT/zephyr/scripts/container.sh" --remove
trap cleanup EXIT INT TERM
"$ROOT/zephyr/scripts/container.sh" "$WS"

echo "--- device tests"
docker exec courier-zbuild /courier/zephyr/scripts/test-all.sh || failed=1

echo "--- nRF54L15 images"
mkdir -p "$ROOT/target/nrf54l15"
docker exec courier-zbuild /courier/zephyr/scripts/build-nrf54l15-all.sh || failed=1

echo "--- gateway for the Raspberry Pi"
mkdir -p "$ROOT/target/raspberry-pi"
if "$ROOT/deploy/raspberry-pi/build.sh" >"$ROOT/target/raspberry-pi/build.log" 2>&1; then
    echo "PASS build of the gateway, start of the armhf program"
    if "$ROOT/deploy/raspberry-pi/vm-test.sh" >"$ROOT/target/raspberry-pi/vm-test.log" 2>&1; then
        grep "^ok\|^PASS" "$ROOT/target/raspberry-pi/vm-test.log"
    else
        echo "FAIL gateway in the emulated machine (target/raspberry-pi/vm-test.log)"
        failed=1
    fi
else
    echo "FAIL build of the gateway (target/raspberry-pi/build.log)"
    failed=1
fi
exit $failed
