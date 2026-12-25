#!/bin/bash
# Runs all tests of the Zephyr module inside the container of container.sh.
#   docker exec courier-zbuild /courier/zephyr/scripts/test-all.sh
# Logs and build directories: /cache/build. Exit code 0 if every test passed.
set -u
export PATH=/cache/cargo/bin:$PATH
export ZEPHYR_BASE=${ZEPHYR_BASE:-/zephyrproject/zephyr}
T=/courier/zephyr/tests
OUT=/cache/build
RADIO=/courier/zephyr/scripts/radio
SIM=$OUT/native_sim/zephyr/zephyr.exe
PEER=$OUT/peer/debug/examples/peer
failed=0
cd /tmp

run() { # name command...
    local name=$1 log=$OUT/$1.run.log
    shift
    if timeout 600 "$@" >"$log" 2>&1; then
        echo "PASS $name"
    else
        echo "FAIL $name ($log)"
        failed=1
    fi
}

build() { # name board source [cmake args]
    local name=$1 board=$2 source=$3
    shift 3
    if ! { [ -f "$OUT/$name/build.ninja" ] ||
        nice cmake -GNinja -B "$OUT/$name" -S "$source" -DBOARD="$board" "$@"; } \
        >"$OUT/$name.build.log" 2>&1 ||
        ! nice ninja -C "$OUT/$name" >>"$OUT/$name.build.log" 2>&1; then
        echo "FAIL $name does not build ($OUT/$name.build.log)"
        failed=1
        return 1
    fi
}

mkdir -p $OUT
export ZEPHYR_TOOLCHAIN_VARIANT=host
N=native_sim/native/64
build t_storage $N $T/storage && run storage $OUT/t_storage/zephyr/zephyr.exe -flash_in_ram
build t_storage_nor $N $T/storage -DEXTRA_CONF_FILE=nor.conf -DDTC_OVERLAY_FILE=nor.overlay &&
    run storage_nor $OUT/t_storage_nor/zephyr/zephyr.exe -flash_in_ram
build t_storage_settings $N $T/storage -DEXTRA_CONF_FILE=settings.conf \
    -DEXTRA_DTC_OVERLAY_FILE=settings.overlay &&
    run storage_settings $OUT/t_storage_settings/zephyr/zephyr.exe -flash_in_ram
# Courier and the settings subsystem on one partition: the build must refuse it.
rm -rf $OUT/t_storage_shared
if nice cmake -GNinja -B $OUT/t_storage_shared -S $T/storage -DBOARD=$N \
    -DEXTRA_CONF_FILE=settings.conf >$OUT/t_storage_shared.build.log 2>&1 &&
    ! nice ninja -C $OUT/t_storage_shared >>$OUT/t_storage_shared.build.log 2>&1 &&
    grep -q "use the same partition" $OUT/t_storage_shared.build.log; then
    echo "PASS storage_shared_partition_refused"
else
    echo "FAIL a build with a shared partition must fail ($OUT/t_storage_shared.build.log)"
    failed=1
fi
build t_ble_port $N $T/ble_port && run ble_port $OUT/t_ble_port/zephyr/zephyr.exe
build t_interface $N $T/interface && run interface $OUT/t_interface/zephyr/zephyr.exe -flash_in_ram
build t_power_cut $N $T/power_cut &&
    run power_cut python3 $T/power_cut/run.py $OUT/t_power_cut/zephyr/zephyr.exe

(cd /courier && nice cargo build --locked -p courier-zephyr --example peer \
    --target-dir $OUT/peer) >$OUT/peer.build.log 2>&1 || { echo "FAIL peer"; failed=1; }
if build native_sim $N /courier/zephyr/samples/device; then
    run smoke /cache/venv/bin/python $RADIO/smoke.py $SIM 9000
    run e2e /cache/venv/bin/python $RADIO/e2e.py $SIM $PEER 9010
fi

# The 32-bit program for Raspberry Pi OS 11 (glibc 2.31), under emulation.
A=$OUT/native_sim_debian11
if /courier/zephyr/scripts/debian11-toolchain.sh >$A.build.log 2>&1 &&
    CROSS_COMPILE=/cache/debian11/bin/arm-linux-gnueabihf- BUILD=$A \
        nice /courier/zephyr/scripts/build-native-sim-armv7.sh >>$A.build.log 2>&1; then
    printf '#!/bin/sh\nexec qemu-arm -L /cache/debian11/sysroot %s "$@"\n' \
        $A/zephyr/zephyr.exe >$A/run.sh
    chmod +x $A/run.sh
    run smoke_debian11_armv7 /cache/venv/bin/python $RADIO/smoke.py $A/run.sh 9700
else
    echo "FAIL native_sim_debian11 does not build ($A.build.log)"
    failed=1
fi

# Programs of the demo and MCUboot. Five scenarios at the same time.
if /courier/zephyr/scripts/system-test.sh >$OUT/system.run.log 2>&1; then
    echo "PASS system"
else
    echo "FAIL system ($OUT/system.run.log)"
    failed=1
fi
grep "^PASS\|^FAIL\|^ok" $OUT/system.run.log | sed 's/^/  /'

export ZEPHYR_TOOLCHAIN_VARIANT=zephyr
export ZEPHYR_SDK_INSTALL_DIR=${ZEPHYR_SDK_INSTALL_DIR:-/cache/sdk/zephyr-sdk-1.0.1}
if build t_stack mps2/an521/cpu0 $T/stack; then
    run stack python3 $T/stack/run.py $OUT/t_stack/zephyr/zephyr.elf $PEER
    grep "^courier\|^thread" $OUT/stack.run.log
fi
exit $failed
