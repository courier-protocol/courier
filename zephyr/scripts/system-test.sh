#!/bin/bash
# Builds and runs the system test (radio/system.py) inside the container of container.sh.
#   docker exec courier-zbuild /courier/zephyr/scripts/system-test.sh [scenario...]
# The scenarios run at the same time, about 8 minutes. Logs: /cache/build/system-<scenario>.log
set -eu
export PATH=/cache/cargo/bin:$PATH
OUT=/cache/build
S=/courier/zephyr/scripts
ALL="telemetry update trial refusal attack"
cd /courier
nice cargo build -q --locked -p courier-demo --target-dir $OUT/peer
nice cargo build -q --locked -p courier-suit --features author --target-dir $OUT/peer
BIN=$OUT/peer/debug
# Keys for tests. The public key of the author is part of the device image.
[ -f $OUT/author.pem ] || $BIN/courier-suit-tool keygen --key $OUT/author.pem >/dev/null
AUTHOR=$($BIN/courier-suit-tool public --key $OUT/author.pem)
BUILD=$OUT/mcuboot_native $S/build-mcuboot-native.sh >$OUT/mcuboot_native.build.log 2>&1
BUILD=$OUT/native_sim_update nice $S/build-native-sim.sh \
    "-DEXTRA_CONF_FILE=update.conf;update_native_sim.conf" \
    "-DCONFIG_SAMPLE_AUTHOR_KEY=\"$AUTHOR\"" -DCONFIG_SAMPLE_FW_SEQUENCE=1 \
    >$OUT/native_sim_update.build.log 2>&1

WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
port=9100 failed=0
declare -A pid
for name in ${*:-$ALL}; do
    timeout 1500 /cache/venv/bin/python $S/radio/system.py \
        --sim $OUT/native_sim_update/zephyr/zephyr.exe \
        --mcuboot $OUT/mcuboot_native/zephyr/zephyr.exe \
        --bin $BIN --boot-key $OUT/boot-key.pem --author-key $OUT/author.pem \
        --work "$WORK" --port $port $name >$OUT/system-$name.log 2>&1 &
    pid[$name]=$!
    port=$((port + 10))
done
for name in "${!pid[@]}"; do
    if wait "${pid[$name]}"; then
        grep "^ok\|^PASS" $OUT/system-$name.log
    else
        echo "FAIL system-$name ($OUT/system-$name.log)"
        grep "^ok" $OUT/system-$name.log || true
        tail -5 $OUT/system-$name.log
        failed=1
    fi
done
exit $failed
