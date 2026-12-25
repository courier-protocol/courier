#!/bin/sh
# Prepares a host, or a node of a cluster, for the gateway in a container. Run it as root on the
# host, from this directory. It can be repeated.
#
#   sudo ./prepare.sh            changes the host
#   ./prepare.sh check           only reads
#
# 1. The user `courier-gateway` with the number 65532, without a shell and a password. The bus
#    closes the connection of a number that has no user on the host.
# 2. The bus policy: this user reaches BlueZ and no other service.
# 3. The AppArmor profile, if the host has AppArmor.
set -eu
cd "$(dirname "$0")"
bad=0
no() { echo "MISSING  $*"; bad=1; }
ok() { echo "ok       $*"; }
if [ "${1:-}" != check ]; then
    [ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
    if ! getent passwd courier-gateway >/dev/null; then
        [ -z "$(getent passwd 65532)" ] || { echo "the number 65532 belongs to another user" >&2; exit 1; }
        getent group 65532 >/dev/null || groupadd --gid 65532 courier-gateway
        useradd --uid 65532 --gid 65532 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin courier-gateway
    fi
    install -m 644 dbus-courier-gateway.conf /etc/dbus-1/system.d/courier-gateway.conf
    dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.ReloadConfig >/dev/null
    if [ -d /sys/kernel/security/apparmor ] && command -v apparmor_parser >/dev/null; then
        install -m 644 apparmor-courier-gateway /etc/apparmor.d/courier-gateway
        apparmor_parser -r /etc/apparmor.d/courier-gateway
    fi
fi
if [ "$(getent passwd courier-gateway | cut -d: -f3)" = 65532 ]; then ok "user"; else no "user courier-gateway with the number 65532"; fi
if [ -f /etc/dbus-1/system.d/courier-gateway.conf ]; then ok "bus policy"; else no "bus policy"; fi
if [ -d /sys/kernel/security/apparmor ]; then
    if [ -f /etc/apparmor.d/courier-gateway ]; then ok "AppArmor profile"; else no "AppArmor profile"; fi
else
    echo "note     no AppArmor: remove the lines for the profile from compose.yaml or gateway.yaml"
fi
if [ -S /run/dbus/system_bus_socket ]; then ok "system bus"; else no "/run/dbus/system_bus_socket"; fi
if command -v systemctl >/dev/null && systemctl is-active -q bluetooth 2>/dev/null; then ok "BlueZ runs"; else no "service bluetooth (package bluez)"; fi
if [ -n "$(ls /sys/class/bluetooth 2>/dev/null)" ]; then ok "adapter $(ls /sys/class/bluetooth | tr '\n' ' ')"; else no "Bluetooth adapter"; fi
exit $bad
