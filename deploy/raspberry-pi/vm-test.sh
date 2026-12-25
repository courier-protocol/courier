#!/bin/sh
# Runs the armhf gateway in an emulated machine with Debian 11 and BlueZ 5.55, against the device
# sample on native_sim. Needs Docker, the container of zephyr/scripts/container.sh, a run of
# zephyr/scripts/system-test.sh before (it builds the device) and of build.sh.
#
#   deploy/raspberry-pi/vm-test.sh
#
# The Bluetooth controller is virtual: Bumble, at a serial port of the machine.
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/../.." && pwd)
VM=$ROOT/target/raspberry-pi/vm
mkdir -p "$VM"
if [ ! -f "$VM/root.cpio.gz" ] || [ "$DIR/vm" -nt "$VM/root.cpio.gz" ] ||
    [ -n "$(find "$DIR/vm" "$DIR/courier-gateway.service" -newer "$VM/root.cpio.gz")" ]; then
    docker run --rm --name courier-pi-rootfs -v "$DIR":/src:ro -v "$VM":/out \
        courier-pi-build sh /src/vm/rootfs.sh
fi
# TRACE=1 shows the HCI traffic of the machine.
docker exec -e TRACE="${TRACE:-}" courier-zbuild sh -c '
    O=/cache/build
    exec timeout 1500 /cache/venv/bin/python /courier/zephyr/scripts/radio/system.py \
        --sim $O/native_sim_update/zephyr/zephyr.exe --mcuboot $O/mcuboot_native/zephyr/zephyr.exe \
        --bin $O/peer/debug --boot-key $O/boot-key.pem --author-key $O/author.pem \
        --machine /courier/target/raspberry-pi --port 9200 raspberry_pi'
