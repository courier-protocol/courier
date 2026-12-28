#!/bin/sh
# Starts the built programs once: a virtual device sends a message through the gateway to the
# server, on this computer. No Bluetooth.
#
#   scripts/test-programs.sh <directory with the programs>
set -eu
programs=$(cd "${1:?directory with the programs}" && pwd)
work=$(mktemp -d)
cd "$work"
"$programs/courier-setup" --dir demo
"$programs/courier-server" --dir demo --listen 127.0.0.1:18443 >server.log 2>&1 &
server=$!
sleep 2
"$programs/courier-gateway" --ca demo/ca.pem --resolve iot.example.com=127.0.0.1:18443 \
    --allow-private --virtual-device demo >gateway.log 2>&1 &
gateway=$!
trap 'kill $server $gateway 2>/dev/null; rm -rf "$work"' EXIT
i=0
until grep "^uplink from .*: reading 1" server.log; do
    i=$((i + 1))
    if [ $i -gt 60 ]; then
        cat server.log gateway.log >&2
        echo "FAIL: no message in 60 s" >&2
        exit 1
    fi
    sleep 1
done
echo "PASS"
